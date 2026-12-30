<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# Repository boundaries: what stays public, what moves private (ADR 0086 Phase 2)

**Status:** decided 2026-12-14: one public repository, nothing moves (below). Moving code is a Red step, the operator's.
**Decision it serves:** [ADR 0086](../adr/0086-source-available-licensing.md) D3 and §4.

## The constraint that shapes everything

Every file in this repository up to ADR 0086 has been public under HRL-1.0, in git history and in 10 forks.
Moving a directory to a private repository **protects only the work done after the move**. No history rewrite or
force-push is proposed; it would not reach the forks and would break every clone. The value of a split is that new
weights, intelligence, PoP control-plane work and provisioning stop landing in public.

The second constraint is the build. **The shipping kernel compiles code from `os/conductor` and `os/neuro`**:

- `kernel/build.rs:99` builds `os/conductor/el0-harness`;
- `kernel/build.rs:146` builds `os/neuro/el0-neuro` (`neuro` is a shipping feature);
- `hal/src/conductorabi.rs` uses `include_str!` on `conductor-core/src/abi.rs` and `el0-harness/src/main.rs`;
- `worker-engine` links `conductor_core`.

Moving those directories private as a whole means the public repository can no longer build what devices run.

## Inventory (files tracked, 2026-12-14)

| Class | Paths | Why |
|---|---|---|
| **A · stays public (HRL)** | `os/kernel` (625), `os/mission-control` (220), `os/build` (32), `os/drivers`, `appliance/*`, `onboarding/{setup-ui,wifi}`, `onboarding/enrollment/responder-sim`, `tools/{ci,flash,fuzz,diagnostics,build,firmware,release-gate,pi4-wsensor}`, `docs/{adr,architecture,security,compliance,getting-started,releases,roadmap,storage}`, `hardware/` (CERN), `legacy/` (frozen) | The product and its proof: what runs on the device, how it is built, signed and gated. Public source is the security-transparency promise. The HRL already restricts use. |
| **B · split: device runtime public, the rest private** | `os/conductor` (231), `os/neuro` (40) | The shipping kernel embeds part of them (above). Keep the **on-device runtime and its ABI** public: `el0-harness`, `el0-neuro`, `conductor-core` (ABI), `neuro-contract`, `neuro-hnx` (loader, verification), `neuro-l1`. Move **model building and LM work** private: `neuro-gguf`, `neuro-lm`, `neuro-build`, `tok-build` (`hnx-lm` packer), `conductor-mock`, `conductor-p0`, `neon-proof`, `runtime-proof`. Check the crate graph again before moving anything. |
| **C · move private (nothing public depends on them)** | `tools/neuro-research` (354), `tools/neuro_policy` (12), `tools/intel-data` (100), `tools/provisioning` (26), `onboarding/enrollment/superpop` (SASE PoP control plane; **moved 2026-12-30**), `docs/research` (332: competitive, market and Neuro research) | ADR 0086 D3 lists them by name: training pipelines and research, proprietary threat intelligence, provisioning infrastructure, SASE control plane. Cutting them out needs CI edits only: `tools/ci/lockfiles.txt`, `g0_wiring.py` and `gates.sh` entries for `neuro-research`, `superpop` and `docs/research`, plus the few doc links (7 from `docs/research`). |
| **D · operator decision** | `tools/factory` (33), `docs/factory`, `docs/autonomous-agent`, `tools/detbench` | ADR 0086 names the software factory as IP. But it **runs this repository's CI** (`ci.yml`, `factory.yml`, `autoheal.yml`; g0 runs its 298 self-tests). Private would mean a private repo plus a reusable workflow or action with a deploy key. `tools/detbench` is used by `build-heqk.yml`. |

Weights and key material are **not in the repository** today (checked 2026-12-14). The binaries are third-party
(Raspberry Pi `usbboot`, CYW43455 firmware) or test fixtures. That rule should stay: weights and signing seeds
never enter the public repository.

## Recommended order

1. **Freeze first (a cheap, reversible CI change).** Add a g0 check: a PR that **adds** files under a class-C or
   class-D-private path fails, with "this belongs in the private repo". Existing files stay until they move. This
   stops new protected work landing in public from day one.
2. **Create the private repositories** (`hookprobe/models`, `hookprobe/intelligence`, `hookprobe/commercial`) as
   the operator's step.
3. **Move class C** with `git filter-repo --path …` into the private repositories, keeping their history there,
   then delete the paths here in one PR (the CI edits listed in class C).
4. **Split class B** along the crate graph. The public side keeps building the shipping kernel. Confirm with the
   shipping-payload sha, which must be unchanged.
5. **Decide class D.** The recommendation is to keep the factory public for now: its value is process, the gates
   are a transparency asset, and moving it means rebuilding CI wiring. Revisit when it holds prompts or lessons
   worth protecting.

## Operator decision (2026-12-14): one public repository, nothing moves

**There is no private repository, and all work is public.** Classes B, C and D stay in `hookprobe/hookprobe` under
the HookProbe Home and Research License. The steps above (freeze, private repositories, `filter-repo` moves,
crate split) are **not adopted**. They are kept here as the record of the option that was considered.

Protection is therefore entirely legal (ADR 0086 D3):

- the HRL;
- the commercial agreement;
- the HookProbe name and marks (reserved, LICENSE §8);
- if counsel advises, patents for the techniques worth protecting.

Secrecy applies only to security material: signing keys, seeds, device secrets and credentials, which never enter
the repository.
