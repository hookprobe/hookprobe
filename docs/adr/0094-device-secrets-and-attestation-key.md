<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0094 — No shared attestation key; device secrets tied to the release version after a verified first stage

**Status:** ✅ **Accepted (operator, 2026-12-29).** D1 is built (PR #3206, not yet run on a device), D2 is a rule from now
on, D3 waits for TC-02 and TC-03. It answers findings F-13 and F-02 of the
[Raspberry Pi 4 assessment](../security/assessments/heqk-rpi4/design-proposals.md), whose plan asked for this record
before any code. Until 2026-12-29 it was the draft with the number 0093.
**Date:** 2026-12-29 · **Deciders:** operator
**Scope:** HBoot, the hand-over from HBoot to the kernel, the kernel's sealed data. No fuse is written by anything here.

## Context (from the code at `325fd68ec`)

1. **One device root.** HBoot reads the device secret from OTP and derives one key,
   `SRK = SHA-256("HEQK-SEAL-SRK-v1" ‖ secret)`. Every kernel that HBoot starts gets this same value
   (`hboot/src/main.rs`, `SealHandoff`). It does not depend on which kernel runs.
2. **The SRK is not only for stored data.** The TLS identity, the setup network's password (it may be printed on a label),
   the device's MAC addresses, the control-plane identity, the owner journal, the evidence log and the model floor are
   all derived from it. A new SRK would change the device's identity, not just its files.
3. **A shared private key (F-13).** On a unit whose OTP is blank or unreadable, HBoot signs the boot quote with an
   attestation key that is compiled into every image. Anyone with an image can sign a quote for such a unit. Such a unit
   has no SRK either, so it already runs without TLS and without stored data: it is not a customer unit.
4. **Nothing verifies HBoot (TC-03, SEC-3).** The boot firmware loads one file that holds HBoot **and** the kernel.
   Whoever can write that file can replace HBoot, read the secret from OTP and derive every key.
5. **Version numbers.** An image is refused below HBoot's floor, and a network update below the running version. Both
   compare the security version (SVN), and every image so far has SVN 1. An older image is therefore accepted today.

Point 4 decides the order. Tying the SRK to the kernel stops nobody who can write the boot file, and against a network
update the version check does the work as soon as SVN is raised.

## Decision

**D1. A production HBoot holds no shared attestation key (F-13).** Tied to the feature `release-root`, the production
boot key choice, so development and bench images keep today's HBoot bytes and the pin does not move.
- Without a device secret, HBoot signs nothing. It clears the quote page and the key page and sets
  `BootInfo.quote_pa` and `eph_pa` to 0.
- The kernel reports `not attested` with the reason, and no row that needs a certificate can pass.
- `os/build/heqk-boot-key-check.sh` then has no shared key to find in a production build. This is what TC-01 waits for.
- The random per-boot key labelled "unattested", the other option in the remediation plan, is not taken: a signature
  that proves nothing invites somebody to check it.

**D2. SVN is raised with every release that fixes a security fault (F-02, the part that works today).** The rule goes
into the release procedure (`docs/design/heqk-svn-and-sec3-plan.md`, section 1). The first production release has SVN 2. No new code. An installed device then
refuses to go back over the network. HBoot's own floor moves only with a new HBoot, over USB.

**D3. Tying the secrets to the version waits for a verified first stage (TC-02 and TC-03).** Built earlier it would add
a migration risk to every device and no protection. When it is built, it is built like this:
- **What is bound:** the signer and the SVN, not the exact kernel. An exact-kernel binding loses the data at every update.
- **A chain of keys:** `K[MAX] = KDF(secret)`, `K[n-1] = KDF(K[n])`. HBoot hands over `K[svn]` of the image it started.
  A newer kernel can compute the older keys; an older kernel cannot compute the newer ones.
- **What is wrapped:** one small record, holding the device root. The device root keeps its value, so identities, the
  setup password and all stored data stay as they are. Only the record is sealed again.
- **When:** the new kernel writes the record under `K[svn]` only **after** its trial boot is confirmed. Until then the
  old record stays, so the fallback slot can still read it. Afterwards an older version cannot, which is the purpose.
- **What it cannot do:** for a device already in use, the old value can still be computed from OTP by an old, genuine
  HBoot. Only a new device root would end that, and it would change the device's identity. That choice is made then.

## Consequences

- D1 needs a new HBoot. It can ship in the same step as the production boot keys, which needs USB in any case.
- A unit with blank OTP loses its (worthless) quote in production. Bench units keep it.
- F-02 stays open, with its reason written down, and closes with TC-03. Until then the honest statement is: *any kernel
  signed with the boot key, from this version on, can read this device's secrets*.
- TC-03 becomes more important: it is what makes D3, and the claim that stored data is safe on a stolen card, true.

## How it is proved

| Part | Proof |
|---|---|
| D1 | a production-root build contains none of the listed shared key bytes; on metal, a unit with a device secret attests as today; the blank-OTP path by a host test of the decision, as no unit is blanked for it |
| D2 | `os/build/svn-advance-check.sh`, and on metal: an update to SVN 2, then a refused update back to SVN 1 |
| D3 | not before TC-03; host vectors for the chain, a power cut at each step of the wrap, a failed trial boot that still reads its data |

## The operator's answers (2026-12-29)

1. **D1:** accepted with the merge of PR #3206: a unit without a device secret signs nothing.
2. **D2:** yes, the version is raised with every security release, and the first production release is SVN 2.
3. **D3:** wait for the verified first stage (TC-02 and TC-03); the chain of keys is not built now.
