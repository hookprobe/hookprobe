<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0102 — One system, two deployment profiles: `heqk-only` and `hookprobe-full`

**Status:** ✅ **Accepted by the operator 2027-01-02**, in force from the merge of this file. Until then it was the draft `two-profiles` (2026-12-24, revised
2027-01-02). The acceptance covers D1 to D8 and the five answers at the end. HomePods has to confirm that the detection rules can be taken out without touching `decide()`. Nothing in
the shipping image changes by it.
**Deciders:** operator; os-architect; HomePods for anything in `os/kernel/**`; the hardware program (ADR 0064) for D6.
**Relates to:** ADR 0003 (platform manifest), ADR 0023 (enforcement), ADR 0047 (heqk everywhere), ADR 0058 (owner-signed configuration), ADR 0074 and 0095 (signed
programs and their rights), ADR 0086 (licensing), ADR 0089 D3/D4.

## Context

The operator decided on 2026-12-24: one system with two capability profiles, one image and build lineage, through signed, versioned capability manifests.
`heqk-only` is a complete environment of its own and is addressed to military and business customers, on two hardware models. Background:
[`PROFILE_CAPABILITY_MATRIX.md`](../architecture/PROFILE_CAPABILITY_MATRIX.md), [`RATIFICATION_2026-12-24.md`](../architecture/adr-proposals/RATIFICATION_2026-12-24.md).

**What was learned since the first version:**

- **`heqk-only` can be built and booted in the emulator.** The list is `os/kernel/profiles/heqk-only.txt`; CI builds it, refuses a Neuro, RF or Conductor crate in it, and boots it
  (since 2027-01-01). Nothing of it ran on a CM5.
- **What ships today is `hookprobe-full`.** The shipping list carries Neuro and, since 2026-12-29, the evidence graph.
- **Room is not the obstacle it was.** The shipping image had 2,970,480 B on 2026-12-29 and 167,256 B left in the boot loader's window, not 34 KiB. An image with every optional plane
  was not measured.
- **Programs can come as signed packages** (ADR 0074), with rights that stand in the package (ADR 0095). Today only HookProbe signs them.
- **The first version's D4 was unsafe.** It said that a missing or broken manifest gives `heqk-only`. Every device in use has no manifest. An update would have
  switched detection off in all of them, and later anyone able to damage one file could have done the same.

## Decision

### D1 · Two named deployment profiles of one system **[operator's decision 2026-12-24]**
`heqk-only` and `hookprobe-full`: one source tree, one build pipeline, one release number. Both are HookProbe OS on heqk. "Deployment profile" is the term; the hardware profile of
ADR 0003 keeps its meaning.

### D2 · `heqk-only` is complete alone **[vision]**
It boots, serves management, forwards packets, heals and updates with no HookProbe service present. No HookProbe service is on its boot path, in its supervisor's critical set, in
`decide()` or in the packet path.

**The line: the mechanism is heqk, the judgement is HookProbe.**

| heqk, in both profiles | HookProbe service, in `hookprobe-full` only |
|---|---|
| Packet filter by the owner's policy and the allow-list floor | Detection rules, and the lists they use |
| `decide()` and the machinery that checks and runs rules | Incidents and the QSecBit score |
| Protection of the device itself: malformed frames, floods | Neuro, evidence graph, explanation |
| The choice of Wi-Fi channel (`ari`): it keeps the access point working and judges nobody | RF sensing, mesh intelligence, the security workspaces |

The Conductor's engine is in neither list: it is a program both profiles may take as a signed package, where the memory is enough. Nothing in it needs HookProbe's services.

### D3 · The manifest is part of the signed image **[vision]**
The manifest names the deployment profile, its version, the release, the optional planes with their memory and time budgets, and the authorised rule sets. **It is built into the image.** So
the image's own two signatures cover it, and the image's security version stops an older one. There is no second file, no second key and no second counter.

**Two feature lists of one lineage make two images**, and the build writes the manifest from the list. A plane that is not in the profile is not in the image, which is a stronger
statement than "switched off", and CI already checks it. A plane that comes as a package is loaded only if the manifest names it.

### D4 · Protection is never lost in silence **[vision; replaces the first version of the draft]**
- An image whose manifest cannot be read does not become a smaller profile. The build refuses it, and so does the device before it installs it.
- A device running an image from before this record counts as `hookprobe-full`, because that is what it is.
- **A change of profile is an installation the owner confirms by name**, with a list of what goes. An ordinary update that would change the profile is refused.
- The profile is shown in Mission Control and in `/api/capabilities`. What is not in it is "not in this profile", never an empty page.

### D5 · Optional planes are isolated services with declared budgets **[vision]**
Each runs at EL0 with a fixed budget in the supervisor table, is never critical, and on failure is switched off and reported. The rest goes on. No new privileged code beyond capability
tokens, one ring per service and a raw timestamp read.

### D6 · Addressing **[operator's decisions 2026-12-24 and 2027-01-02]**
- **`heqk-only`:** military and business customers. The two models differ in hardware only, expressed as a hardware profile and the grants of ADR 0003. No code asks for the model.
- **`hookprobe-full`:** everybody else, and any of those who want detection. It is the product as it ships, for homes and businesses, and the default. No customer group is shut out of either.
- Licensing follows ADR 0086 and not the profile: households, and universities for research, free; everybody else pays. Receive-only RF (ADR 0099) holds for both. No certification or
  military-standard claim is made.

### D7 · Linux-free and hardware claims stay per platform **[realized: ADR 0047 D4, ADR 0064 D7]**
Restated only.

### D8 · What has to be true before `heqk-only` is given to anyone **[vision]**
Until then it is a candidate that exists in the emulator, and no text calls it a product.

1. The detection rules and the score are out of its image (gap G2). Today they are in the kernel in both profiles.
2. It has a management page without the security workspaces (gap G1).
3. It boots, forwards, heals a fault and updates on a CM5, with no HookProbe service.

## Consequences

- Two images to build and test for each release. The second test run in the emulator exists already.
- Kernel work for HomePods: a switch around the detection rules and the score, the manifest in the image, and the check before an installation. Mission Control: a smaller bundle.
- The owner can still switch a plane off by a signed setting (ADR 0058). Nobody can switch on what the image does not carry.
- **"Run your own programs" is not true yet.** ADR 0095 D7 lets only HookProbe sign. A customer's own signature needs a record of its own, with a threat model. Until it
  exists, no text may offer it for `heqk-only`.
- Who holds the signing root of a customer's own devices is a separate decision, and this record does not touch it.

## Answers to the draft's five open items (accepted 2027-01-02)

1. **Who `hookprobe-full` is addressed to.** Homes and businesses, as the default, with no group shut out (D6). This is a business decision; nothing in the code depends on it.
2. **Where the line of D2 is.** The mechanism is heqk, the judgement is HookProbe. Two of our documents disagreed here:
   [`HOOKPROBE_FULL_STACK_VS_HEQK_ONLY.md`](../architecture/HOOKPROBE_FULL_STACK_VS_HEQK_ONLY.md) had the detectors in the core, the matrix did not. This follows the matrix, and the first one is corrected with this record. HomePods has to say whether the
   rules can be taken out without touching `decide()`.
3. **One image switched by a manifest, or two feature lists.** Two lists (D3). One image would carry the detection code to customers who chose not to have it.
4. **Who signs the manifest.** The release key, by signing the image. The owner's key can narrow, never widen.
5. **Whether ADR 0074 is the mechanism for planes.** For what does not fit or is optional in both profiles, such as the Conductor's engine. What belongs to a profile is built in.
