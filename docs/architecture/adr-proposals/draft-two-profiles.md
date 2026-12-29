<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR draft `two-profiles` — One system, two deployment profiles: `heqk-only` and `hookprobe-full`

**Status:** 🟡 **Draft for the operator (revised 2026-12-24 after the operator's decision DEC-01).** Not proposed
in `docs/adr/` yet; in force only when the operator merges it there. The file name keeps the first draft's wording.
**Deciders:** operator; os-architect; HomePods for anything in `os/kernel/**`; the hardware program (ADR 0064) for D6.
**Relates to:** ADR 0003 (platform manifest), ADR 0044, ADR 0047 (heqk everywhere), ADR 0058 (owner-signed
configuration), ADR 0074 (signed workload store), ADR 0086 (licensing), ADR 0089 D3/D4.

## Context

heqk already runs on the CM5 with no Linux and serves Mission Control itself **[realized]**. The operator decided
on 2026-12-24 that there is one system with two capability profiles on one image and build lineage, implemented
through signed, versioned capability manifests. The operator also decided that `heqk-only` is addressed to both
military and business customers, on two hardware models. Background and evidence:
[`../PROFILE_CAPABILITY_MATRIX.md`](../PROFILE_CAPABILITY_MATRIX.md),
[`RATIFICATION_2026-12-24.md`](RATIFICATION_2026-12-24.md).

## Decision

### D1 · Two named deployment profiles of one system **[operator's decision 2026-12-24]**
`heqk-only` and `hookprobe-full`. One source tree, one build pipeline, one release number. They are never
separate operating systems or codebases. Both are HookProbe OS on heqk. "Deployment profile" is the term; the
hardware profile of ADR 0003 keeps its meaning.

### D2 · `heqk-only` is complete alone **[operator's decision; the line itself is vision]**
It boots, serves management, forwards packets, heals and updates with no HookProbe service present. No HookProbe
service is on its boot path, in its supervisor's critical set, in `decide()` or in the packet path (extends
ADR 0089 D4). Which functions are heqk and which are HookProbe services is listed in the matrix.

### D3 · A signed, versioned manifest selects the profile **[vision]**
The manifest names the deployment profile, a version counter that only increases, the release it applies to, the
optional planes allowed to start with their budgets, and the authorised rule sets. It carries the same hybrid
signature as images. A plane starts only if the manifest names it and the hardware grant of ADR 0003 holds.

### D4 · Failure selects the smaller profile **[vision]**
A missing, invalid or older manifest gives `heqk-only`. It never prevents boot.

### D5 · Optional planes are isolated services with declared budgets **[vision]**
Each runs at EL0 with a fixed budget in the supervisor table, is never critical, and degrades to "not granted" on
failure. No new privileged code beyond capability tokens, one ring per service and a raw timestamp read.

### D6 · Addressing: one profile, two hardware models **[operator's decision 2026-12-24]**
`heqk-only` is addressed to both military and business customers. The difference between the business model and
the military model is in the hardware, expressed as a hardware profile in `appliance/` and the capability grants of
ADR 0003. The software, the build and the release number are the same on both, and no code branches on the model.
Both need a commercial licence (ADR 0086). Receive-only RF (draft `rf-sensing`) applies to both, and no certification or
military-standard claim is made. Who `hookprobe-full` is addressed to is not decided here.

### D7 · Linux-free and hardware claims stay per platform **[realized: ADR 0047 D4, ADR 0064 D7]**
Restated only.

## Consequences
- A second feature list or a manifest switch to build and gate; a gate that builds and boots `heqk-only` alone.
- Mission Control must be separable into an administration bundle and the workspaces (matrix, gap G1).
- Detection code now compiled into the kernel needs a boundary (gap G2). That is kernel work for HomePods.
- A place to refuse features that would make `heqk-only` depend on them.

## Open items (for the operator)
1. Who `hookprobe-full` is addressed to.
2. Where the line of D2 is drawn for the packet filter and self-protection.
3. One image switched by manifest, or two feature lists of one lineage. The shipping image has about 34 KiB of
   room in the boot loader's window, so this needs a measurement first.
4. Who signs the manifest: the release key only, or also the owner's key of ADR 0058.
5. Whether the signed workload store of ADR 0074 is the mechanism for planes.
