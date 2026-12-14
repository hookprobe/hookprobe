<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0086 — Source-available licensing, commercial IP protection and repository boundaries

**Status:** 🟢 **Accepted 2026-12-14 (operator); the licence is in force from that date.** Software moves from
AGPL-3.0-only to the **HookProbe Home and Research License 1.0** (`LicenseRef-HookProbe-HRL-1.0`) plus a commercial
licence. Counsel review continues; any change it brings ships as a revised licence version (§10).
**Owner:** FORENSICS SRL (HookProbe is its brand). **Scope:** HookProbe OS, heqk, Mission Control, Neuro, Conductor,
security intelligence, the software factory, hardware and future commercial products.
**Supersedes:** the forward-looking part of the 2026-11-14 licensing decision (`LICENSING.md`, all software
AGPL-3.0-only) and, for future designs only, ADR 0064 D6. **It revokes nothing already granted** (§5).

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

Since 2026-11-14 all of it has been published under AGPL-3.0-only with a commercial alternative, and the hardware
under CERN-OHL-S-2.0.

The AGPL gives transparency and reciprocity. It does not stop a competitor from commercialising the software, as
long as they publish their source. The operator wants the source to stay public and inspectable, with commercial
use reserved.

## 2. Requirements (operator)

1. **Home users:** free personal use protecting their own household. No redistribution.
2. **Universities:** free non-commercial research and teaching (operator 2026-12-14, alongside home users).
3. **Everyone else pays:** businesses (including internal use), governments, charities, MSSPs, OEMs and SaaS.
4. **Competitors:** no right to commercialise HookProbe software or use it to build a competing product.
5. **Source visibility:** the public repository stays public and auditable.

Constraints:

- AGPL and CERN-OHL rights already granted are respected.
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
| §4.1 | Home users | Their own household, on their own equipment, not for any organisation or for payment. A household member's remote-work device on the home network is fine, unless an employer requires, pays for or manages it. The household may modify and build it for its own use, never distribute it |
| §4.2 | Accredited universities and publicly funded non-profit research institutes | Non-commercial research and teaching. Not their production IT, and not commercially sponsored research without written consent |
| §5.1 | Anyone | Inspection: read and audit the source, report vulnerabilities |
| §5.2 | Eligible institutions | Research modifications kept in-house; publish results with short excerpts; no distribution of the software |
| §6 | No one | Competing use is never permitted, whatever the purpose |

Everything else, including distribution, requires a commercial licence (§7).

The text borrows PolyForm's structure (acceptance, patent defence, cure period, no liability) in its own words.
In force from 2026-12-14. §13: Romanian law; exclusive jurisdiction of the courts for the licensor's registered office, with interim relief anywhere (2026-12-14). §10 names the exact AGPL boundary: the last AGPL revision is `24307749e`, and `f94a797d1` applied the HRL.

### D2 — Commercial enterprise licence

A separate written agreement covers internal enterprise deployment, private modifications, production use,
integrations, OEM/white-label, MSSP, SaaS, and support and update entitlements, each scoped by the agreement.
Competitors are excluded from standard commercial terms unless FORENSICS SRL approves in writing. "Competitor" is
defined in the commercial agreement (Phase 1).

### D3 — One public repository; protection is the licence and the HookProbe marks

**Operator, 2026-12-14: there is no private repository. All work is public, in `hookprobe/hookprobe`.**

The first draft of this ADR proposed keeping these assets private:

- heqk optimisations;
- detection and enforcement implementations;
- Neuro and its training;
- threat intelligence;
- SASE control plane;
- orchestration;
- manufacturing;
- provisioning.

They stay public instead, under the HRL. Their protection is legal, not secrecy:

- the HRL (no commercial or competing use, no distribution, no derivatives);
- the commercial agreement;
- the HookProbe name and marks, which are reserved (LICENSE §8).

What this does and does not protect:

- **It protects:** copying, running, modifying or selling the code, or the weights the licence covers ("software"
  includes models), without a licence.
- **It does not protect:** ideas, architectures and techniques that someone learns by reading and then
  re-implements independently. Copyright covers expression, not ideas. Only patents protect techniques, and patent
  strategy is a Phase 1 item for counsel.

**Two exceptions are security, not IP, and stay out of the repository:**

- signing keys, seeds and device secrets (never committed; gitleaks and the secrets scan enforce this);
- live operational data and credentials.

Trained model weights are not in the repository today. Publishing them is a separate operator decision.

### D4 — Hardware

Published designs keep CERN-OHL-S-2.0 plus commercial, unchanged: `hardware/hookprobe-sbc` rev A. A future,
independently developed design may be published under a proprietary licence. A design derived from a CERN-licensed
one must meet that licence's obligations. ADR 0064 D6 is amended, not rewritten.

## 4. Repository boundaries

**One repository, public: `hookprobe/hookprobe`, under the HRL** (operator, 2026-12-14). The multi-repository split
in the first draft (`specifications`, `commercial`, `intelligence`, `models`, `manufacturing`, private `hardware`)
is **not adopted**. Published hardware stays in `hardware/` under CERN-OHL-S-2.0. The inventory and the decision
record are in [`docs/design/licensing-boundaries-2026-12-14.md`](../design/licensing-boundaries-2026-12-14.md).

## 5. Historical rights

- **Every revision published before this ADR took effect, including release v0.0-26 "Zamolxis", stays available
  under AGPL-3.0-only** to anyone who received it. A changed LICENSE file does not revoke those grants, and no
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
2. **No copyleft dependency:** `tools/ci/deny.toml` no longer allows AGPL/GPL crates. All 31 live lockfiles pass.
   The npm copyleft packages (`sharp`/libvips LGPL, `lightningcss` MPL-2.0) are build-time only and not in the
   shipped bundle.
3. Third-party licence notices on the boot media (`os/build/licenses/`) state the new licence.
4. **Intel feeds:** shipping already requires `commercial_use == "yes"` (`tools/intel-data/heqkdata/licensing.py`).
5. **To add (Phase 4):**
   - a secrets and key-material check (already enforced by gitleaks and the grep tripwire);
   - model and firmware distribution permissions;
   - release packaging blocked on unresolved licensing violations.
6. **External models.** Licensed source is never sent to an external model provider. ADR 0084 currently
   runs on a free third-party endpoint whose retention and training terms FORENSICS SRL does not control. The
   factory's path filter must exclude them (ADR 0085 records every provider transfer).

The factory may find licensing problems and draft fixes. **It may never approve licence terms, relicense a
component or publish protected IP.** All licensing and release-boundary changes are human (Red) decisions.

## 8. Phases

| Phase | Work | Status |
|---|---|---|
| 0 · Ownership | Copyright holders, contributors, CLAs, AGPL and third-party map | **Ownership done 2026-12-14:** all first-party code is FORENSICS SRL; no third-party AGPL dependency; GPL device-tree sources and Cypress firmware are isolated under `os/drivers/firmware/`. |
| 1 · Legal | Counsel reviews the licence text; enterprise agreement; competitor definition; governing law; trademark and patents | **Next:** counsel review |
| 2 · Boundaries | Classify components; decide public vs private | **Done 2026-12-14:** one public repository; nothing moves (D3, §4) |
| 3 · Migration | New licence metadata (**this change**: 1,036 headers, 72 manifests, LICENSE, LICENSING.md); amend ADR 0064 D6; publish policy | In progress |
| 4 · Compliance | The gates in §7.5 | Open |
| 5 · Commercialisation | Enterprise terms, OEM/MSSP agreements, support entitlements | Open |

**Follow-ups this change deliberately leaves alone** (each needs its own PR):

- **Model licence gate.** `os/kernel/kernel/src/main.rs` (`licence_allowed`) and
  `os/kernel/worker-engine/src/main.rs` accept only model bundles whose signed SPDX field is `AGPL-3.0-only`.
  The same identifier is the default along the whole weights chain:
  - `tools/build/worker-engine-model`;
  - the `hnx-lm` packer (`--licence` and `--allow-licence` defaults);
  - `neuro-hnx` `OPEN_WEIGHT_LICENCES`;
  - the Conductor tests (`tok-build`, `conductor-mock`).

  The new ID (28 bytes) fits the bundle's 32-byte licence field, so the format does not change. Changing the
  check alters runtime behaviour and the CM5 shipping payload (frozen until the soak). It also needs the Neuro
  bundles re-signed (Conductor/Neuro owners). Accept both identifiers during the transition.
- **Mission Control copy.** `os/mission-control/src/components/BusinessApp.tsx` tells operators the OS is "free
  under the GNU AGPL-3.0". This changes the shipped UI bundle, so it waits for a release with a shipping-hash note.
- **Historical ADRs** that mention AGPL are records and stay as written.

## 9. Consequences

**Positive:**

- Competitors and unpaid commercial use are excluded for new versions.
- Revenue covers businesses, governments and service providers.
- Public auditability is kept: security transparency, coordinated vulnerability disclosure.
- IP controls are part of CI and the factory.

**Negative:**

- HookProbe is no longer open source (OSI). Community contributions and some goodwill will drop.
- The AGPL snapshot up to this change remains forkable, including commercially with published source.
- All source is public. Ideas and techniques can be learned and independently re-implemented. Only the licence (code and weights), the HookProbe name and marks and, if pursued, patents protect HookProbe.
- A custom licence costs more legal review than a standard one, and enforcement costs money.

## 10. Acceptance criteria

- [x] The HRL is in force (operator, 2026-12-14); the DRAFT banner is removed.
- [ ] Counsel reviews the HRL text (including §13, governing law), the inbound contribution licence and the enterprise agreement; changes ship as a revised licence version.
- [x] Ownership audit (§5, §6).
- [ ] CLA counsel-approved before any outside contribution.
- [x] Historical AGPL and CERN-OHL rights documented (`LICENSING.md`).
- [x] Licence metadata migrated; SPDX gate and cargo-deny green.
- [x] Repository boundaries decided: one public repository (D3, §4).
- [x] The §8 follow-ups (model licence gate, UI copy) shipped: #2421 (`29ad15754`, 2026-12-14).
- [ ] The public licensing statement describes every component accurately.

**Decision (operator, 2026-12-14): Neuro weights.** Newly packed Neuro weights carry `LicenseRef-HookProbe-HRL-1.0` from the first CM5 image built after the doc 100 window; from then on no new bundle uses `AGPL-3.0-only`. Weights published before stay AGPL-3.0-only, and devices keep accepting that ID for them. HookProbe's own synthetic intel data moved to the HRL in #2450; the build host accepts the HRL ID since #2449 (issue #2447).

**Principle: source visibility is a transparency decision, not a commercial-use grant.**
