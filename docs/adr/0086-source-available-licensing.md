<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0086 — Source-available licensing, commercial IP protection and repository boundaries

**Status:** 🟡 **Proposed 2026-12-13; licence model chosen by the operator 2026-12-14.** Software moves from
HRL-1.0 to the **HookProbe Home and Research License 1.0** (`LicenseRef-HookProbe-HRL-1.0`) plus a commercial
licence. **The licence text is a DRAFT pending legal review**, and acceptance needs counsel's approval (§10).
**Owner:** FORENSICS SRL (HookProbe is its brand). **Scope:** HookProbe OS, heqk, Mission Control, Neuro, Conductor,
security intelligence, the software factory, hardware and future commercial products.
**Supersedes:** the forward-looking part of the 2026-11-14 licensing decision (`LICENSING.md`, all software
HRL-1.0) and, for future designs only, ADR 0064 D6. **It revokes nothing already granted** (§5).

## 1. Context

FORENSICS SRL has built substantial engineering and research:

- heqk;
- QSECBIT and NAPSE;
- dnsXai and the detection stack;
- Neuro and on-device inference;
- Mission Control;
- the SASE and PoP plane;
- the hardware program;
- the software factory.

Since 2026-11-14 all of it has been published under HRL-1.0 with a commercial alternative, and the hardware
under CERN-OHL-S-2.0.

The HRL gives transparency and reciprocity. It does not stop a competitor from commercialising the software, as
long as they publish their source. The operator wants the source to stay public and inspectable, with commercial
use reserved.

## 2. Requirements (operator)

1. **Home users:** free personal use protecting their own household. No redistribution.
2. **Universities:** free non-commercial research and teaching (operator 2026-12-14, alongside home users).
3. **Everyone else pays:** businesses (including internal use), governments, charities, MSSPs, OEMs and SaaS.
4. **Competitors:** no right to commercialise HookProbe software or use it to build a competing product.
5. **Source visibility:** the public repository stays public and auditable.

Constraints:

- HRL and CERN-OHL rights already granted are respected.
- Third-party licences are unchanged.
- Protected assets are never published by accident.
- The HookProbe brand, certification and signing authority stay with FORENSICS SRL.
- Licence compliance is a deterministic CI gate.

## 3. Decision

### D1 — The HookProbe Home and Research License 1.0 (custom), not PolyForm Strict

The first draft of this ADR proposed the unmodified **PolyForm Strict 1.0.0**. Its "Noncommercial Organizations"
clause permits use, for any purpose, by every:

- charitable organisation;
- educational institution;
- public research organisation;
- public safety or health organisation;
- environmental protection organisation;
- government institution.

It also permits "any noncommercial purpose", which is ambiguous for internal business use. That would give
governments, hospitals, police and charities the product free, against requirement 3. The PolyForm text cannot be
narrowed and still be called PolyForm.

**The operator therefore chose (2026-12-14) a custom licence, [`LICENSE`](../../LICENSE).** It grants:

| Section | Who | What |
|---|---|---|
| §4.1 | Home users | Their own household, on their own equipment, not for any organisation or for payment |
| §4.2 | Accredited universities and publicly funded non-profit research institutes | Non-commercial research and teaching. Not their production IT, and not commercially sponsored research without written consent |
| §5.1 | Anyone | Inspection: read and audit the source, report vulnerabilities |
| §5.2 | Eligible institutions | Research modifications kept in-house; publish results with short excerpts; no distribution of the software |
| §6 | No one | Competing use is never permitted, whatever the purpose |

Everything else, including distribution, requires a commercial licence (§7).

The text borrows PolyForm's structure (acceptance, patent defence, cure period, no liability) in its own words.
Until counsel approves it, it is a statement of intent; §13 (governing law) is left open for counsel.

### D2 — Commercial enterprise licence

A separate written agreement covers internal enterprise deployment, private modifications, production use,
integrations, OEM/white-label, MSSP, SaaS, and support and update entitlements, each scoped by the agreement.
Competitors are excluded from standard commercial terms unless FORENSICS SRL approves in writing. "Competitor" is
defined in the commercial agreement (Phase 1).

### D3 — Protected IP: kept out of the public repository

The licence restricts **use**. It does not stop people **reading**. The following stay private unless FORENSICS SRL
makes an explicit IP-release decision:

- advanced heqk optimisations;
- proprietary detection and enforcement implementations;
- Neuro weights and training pipelines;
- proprietary threat intelligence;
- the SASE control-plane implementation;
- commercial orchestration;
- manufacturing packages;
- provisioning and signing infrastructure, including keys.

**What can be done first:** stop pushing new work in these areas to the public repository (§4).

### D4 — Hardware

Published designs keep CERN-OHL-S-2.0 plus commercial, unchanged: `hardware/hookprobe-sbc` rev A. A future,
independently developed design may be published under a proprietary licence. A design derived from a CERN-licensed
one must meet that licence's obligations. ADR 0064 D6 is amended, not rewritten.

## 4. Repository boundaries

| Repository | Visibility | Purpose |
|---|---|---|
| hookprobe/hookprobe | Public | Source-available product (this licence) |
| hookprobe/specifications | Public | Protocols, interfaces, selected docs |
| hookprobe/commercial | Private | Commercial-only components |
| hookprobe/intelligence | Private | Proprietary intelligence |
| hookprobe/models | Private | Models, weights, training assets |
| hookprobe/manufacturing | Private | Production hardware assets |
| hookprobe/hardware | Public (historical) / private (future) | Versioned hardware licensing |

The split is staged. Nothing moves until its dependencies, build provenance and ownership have been checked.

## 5. Historical rights

- **Every revision published before this ADR took effect, including release v0.0-26 "Zamolxis", stays available
  under HRL-1.0** to anyone who received it. A changed LICENSE file does not revoke those grants, and no
  HookProbe statement may claim it does. The repository has been public since 2024 (10 forks on 2026-12-14).
- Relicensing applies from this change on. It is possible because **FORENSICS SRL holds the copyright in all
  first-party code**: every committer (homepods, hookprobes/Tomitz) is FORENSICS SRL staff (operator,
  2026-12-14). Bot commits (dependabot, github-actions, autofix) only bump or generate third-party metadata.
- The published CERN-OHL-S-2.0 hardware keeps its grant.

## 6. Contributors and ownership

- Copyright notices name **FORENSICS SRL**, not "HookProbe Contributors". `os/kernel/LICENSE` was corrected here.
- Staff employment contracts or IP clauses are filed for counsel. Romanian Law 8/1996 art. 44 generally vests
  employee-created software in the employer; counsel confirms.
- **No outside contributions** are merged until a counsel-reviewed CLA exists and has been signed. The CLA grants
  the rights the commercial model needs. It is not a copyright assignment unless that is stated.
- Third-party ownership and licence notices are preserved.

## 7. Software factory and CI

Enforced deterministically:

1. **SPDX header on every first-party source** (`tools/ci/spdx_check.py`, gate g0), now
   `LicenseRef-HookProbe-HRL-1.0`.
2. **No copyleft dependency:** `tools/ci/deny.toml` no longer allows HRL/GPL crates. All 31 live lockfiles pass.
   The npm copyleft packages (`sharp`/libvips LGPL, `lightningcss` MPL-2.0) are build-time only and not in the
   shipped bundle.
3. Third-party licence notices on the boot media (`os/build/licenses/`) state the new licence.
4. **Intel feeds:** shipping already requires `commercial_use == "yes"` (`tools/intel-data/heqkdata/licensing.py`).
5. **To add (Phase 4):**
   - protected-path publication check;
   - a public release manifest checked against §4;
   - model and firmware distribution permissions;
   - release packaging blocked on unresolved licensing violations.
6. **External models.** Protected-IP paths (D3) are never sent to an external model provider. ADR 0084 currently
   runs on a free third-party endpoint whose retention and training terms FORENSICS SRL does not control. The
   factory's path filter must exclude them (ADR 0085 records every provider transfer).

The factory may find licensing problems and draft fixes. **It may never approve licence terms, relicense a
component or publish protected IP.** All licensing and release-boundary changes are human (Red) decisions.

## 8. Phases

| Phase | Work | Status |
|---|---|---|
| 0 · Ownership | Copyright holders, contributors, CLAs, HRL and third-party map | **Done 2026-12-14:** all first-party code is FORENSICS SRL; no third-party HRL code; GPL device-tree sources and Cypress firmware isolated under `os/drivers/firmware/` |
| 1 · Legal | Counsel reviews the licence text; enterprise agreement; competitor definition; governing law; trademark and patents | **Next.** Register the HookProbe trade mark (EUTM, classes 9/42/38) |
| 2 · Boundaries | Classify components; mark protected assets; public release manifest | Open |
| 3 · Migration | New licence metadata (**this change**: 1,036 headers, 72 manifests, LICENSE, LICENSING.md); amend ADR 0064 D6; publish policy | In progress |
| 4 · Compliance | The gates in §7.5 | Open |
| 5 · Commercialisation | Enterprise terms, OEM/MSSP agreements, support entitlements | Open |

**Follow-ups this change deliberately leaves alone** (each needs its own PR):

- **Model licence gate.** `os/kernel/kernel/src/main.rs` (`licence_allowed`) and
  `os/kernel/worker-engine/src/main.rs` accept only model bundles whose signed SPDX field is `LicenseRef-HookProbe-HRL-1.0`.
  The same identifier is the default along the whole weights chain:
  - `tools/build/worker-engine-model`;
  - the `hnx-lm` packer (`--licence` and `--allow-licence` defaults);
  - `neuro-hnx` `OPEN_WEIGHT_LICENCES`;
  - the Conductor tests (`tok-build`, `conductor-mock`).

  The new ID (28 bytes) fits the bundle's 32-byte licence field, so the format does not change. Changing the
  check alters runtime behaviour and the CM5 shipping payload (frozen until the soak). It also needs the Neuro
  bundles re-signed (Conductor/Neuro owners). Accept both identifiers during the transition.
- **Mission Control copy.** `os/mission-control/src/components/BusinessApp.tsx` tells operators the OS is "free
  under the HookProbe Home and Research License". This changes the shipped UI bundle, so it waits for a release with a shipping-hash note.
- **Historical ADRs** that mention HRL are records and stay as written.

## 9. Consequences

**Positive:**

- Competitors and unpaid commercial use are excluded for new versions.
- Revenue covers businesses, governments and service providers.
- Public auditability is kept: security transparency, coordinated vulnerability disclosure.
- IP controls are part of CI and the factory.

**Negative:**

- HookProbe is no longer open source (OSI). Community contributions and some goodwill will drop.
- The HRL snapshot up to this change remains forkable, including commercially with published source.
- Public source still exposes implementation details. Private repositories (§4) are the protection for D3.
- A custom licence costs more legal review than a standard one, and enforcement costs money.

## 10. Acceptance criteria

- [ ] Counsel approves the HRL text, fills in governing law, and approves the enterprise agreement.
- [x] Ownership audit (§5, §6).
- [ ] CLA counsel-approved before any outside contribution.
- [x] Historical HRL and CERN-OHL rights documented (`LICENSING.md`).
- [x] Licence metadata migrated; SPDX gate and cargo-deny green.
- [ ] Repository boundaries approved and the D3 assets moved.
- [ ] The §8 follow-ups (model licence gate, UI copy) shipped.
- [ ] The public licensing statement describes every component accurately.

**Principle: source visibility is a transparency decision, not a commercial-use grant.**
