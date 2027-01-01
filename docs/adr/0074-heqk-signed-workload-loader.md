<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0074 — Signed workloads loaded from the artifact store at boot (Conductor KR-2, steps a + b)

**Status:** **accepted (operator, 2026-11-30).** Decision 1: kind-1 (EL0) workloads are signed by the **vendor root
only** (option a); owner-signed code needs its own ADR. Decision 2: accepted **independently of ADR 0072**. Kind 2 stays
fixed to the boot trust root (D3). G46 security review still applies before the shipping flavour takes it. **Interim key (operator, 2026-11-30):** kind 1 is verified against the boot trust root pair, domain-separated by
`HQ-workload-v1`; a dedicated workload key from release engineering replaces it before shipping (release gate TC-08). **Since 2026-12-24 that key is in `trustkeys.rs` and is the only one a CM5 accepts for kind 1;** QEMU still takes the development boot pair.

## Context

`os/conductor/KERNEL_REQUESTS.md` KR-2 asks for a runtime workload loader; HomePods' 2026-11-24 response agreed to
it in four steps. On 2026-11-30 the worker-core session measured why steps (a) and (b) are now the gate for P5 on
CM5:

| Item | Size |
|---|---|
| Shipping CM5 payload (main d1ef6c94) | 3,118,616 B of 3,137,736 B (19,120 B headroom) |
| `worker_engine.elf` (P3 metal PASS 2026-11-30, `smpmetal`) | 332,512 B |
| `el0_harness.elf` (#1778, `[P-harness]`) | 131,424 B |
| conductor crates on core 0 | ≈ 50 KB |

That is about 0.5 MB, about 25× the headroom. Both ELFs are `include_bytes!` inputs today, covered only by the boot
signature. Every new server costs image budget, and an update needs a full OS image.

The pieces already exist and are reused here, not rebuilt:
- the hybrid Ed25519 + SLH-DSA verifier (`boot-abi/src/verify.rs`);
- the A/B artifact store with SVN floors and rollback (`artstore.rs`, `[P-artstore]`);
- the bounds-safe static ELF loader with W^X (`elf.rs`, `[P-elf]`), now with `parse_in(img, lo, hi)` for non-EL0
  windows (#1779);
- one address space per EL0 server (`el0as.rs`);
- the supervisor table and journal (`hal::superv`);
- the worker-core engine path (`smp::engine_load`, `[P-smp-simd]` on metal).

## Decision

### D1 — The `HQW1` package

`HQW1` = `magic ‖ manifest (fixed 256 B) ‖ ELF`, signed with the existing hybrid scheme under a new domain tag,
`HQ-workload-v1`. No other tag or key accepts it, and it accepts no other artifact.

**Manifest fields** (little-endian, fixed offsets; unknown `kind` or a non-zero reserved field is refused):

| Field | Meaning |
|---|---|
| `kind` | `1` = EL0 server, `2` = worker-core engine image (D3) |
| `name[16]` | must match the supervisor table entry (kind 1) or `"engine"` (kind 2) |
| `version`, `svn` | `svn` is the rollback floor, per name, in the artifact store's floor table |
| `target` | `cm5-a76` or `qemu-virt`; a mismatch is refused |
| `abi` | the IO-page ABI version the kernel host speaks for this name (e.g. `conductor_core::abi` for the harness) |
| `window_lo`, `window_hi` | the virtual window the ELF must fit; it must equal the kernel's constant for that name (`hal::conductorabi` for the harness; `arch_aarch64::smp::{ENGINE_VA, ENGINE_MAX}` for the engine) |
| `mem_max` | text + rodata + data + bss bound, checked against the window and reserved at admission |
| `budget_us` | the per-excursion budget (kind 1), capped by the kernel's constant |

**Grants are not in the manifest in this ADR.** A loaded server gets exactly what its built-in host gives it today,
and nothing more: an IO page, its stack, its supervisor entry. Manifest-declared grants (rings, topics, device MMIO,
FP/SIMD per ADR 0072) belong to step (c).

### D2 — A `workload` artifact type

A new type in the A/B artifact store, one slot pair per `name`, with the existing upload → verify → activate →
rollback flow (owner-signed envelope, as every upload). The size cap per slot is 1 MiB. It lives in the Store
region; no new DataVolume region is needed.

### D3 — Admission at boot (load-once), two kinds

**Kind 1 (EL0 server)** is admitted after the store mounts and before the AP loop starts:

1. Verify the signature, the domain tag and SVN ≥ floor. Then check the target, the ABI, and that the name is one the
   kernel has a host for.
2. `elf::parse(img)` (the EL0 window); segments must lie inside `[window_lo, window_lo + mem_max)`, with no W+X.
3. Load into a fresh address space exactly as `harness::load` / `neuro::load` do today, and register with the
   supervisor under the existing entry.

**Kind 2 (worker-core engine image)** is admitted early, before any worker core starts (worker-core session review,
#1784):
- `smp::engine_load` is called once only.
- The worker tables are built from the engine segments at `start_core`.
- `start_core` must run before any EL0 task switches TTBR0 (on CM5, `main.rs` before the store is read).

The steps:
1. Read the active kind-2 slot by **polled eMMC** straight after the DataVolume bounds are known and before
   `start_core`, then verify it (signature, tag, SVN, target).
2. Additional refusals for kind 2, beyond `parse_in`'s own:
   - a writable segment;
   - more than 8 segments;
   - a segment VA not page-aligned;
   - an entry point outside an executable segment;
   - anything outside `[smp::ENGINE_VA, smp::ENGINE_VA + smp::ENGINE_MAX)` (the constants live in `arch_aarch64::smp`).
3. **Decide once, before the single `engine_load`:** the verified store image, or the built-in if the flavour still
   embeds one, or none (workers run without an engine). The engine is never loaded and then replaced.
4. `elf::parse_in(img, ENGINE_VA, ENGINE_VA + ENGINE_MAX)`, then `smp::engine_load`. The image is mapped only in
   worker cores' private tables, never in an EL0 address space, never on core 0.

**Kind 2 is kernel-equivalent code.** It runs at EL1 on the worker (a direct call from `worker/src/exec.rs`) under the
one shared stage-2, which covers all kernel RAM. Therefore:
- it is accepted **only under the boot trust root**, the key that signs the OS image;
- this is a fixed rule, outside Decision 1;
- an owner key can never sign a kind-2 workload, whatever Decision 1 says.

**Any refusal (either kind) leaves the kernel exactly as if the workload were absent.**
- The name's host reports "not loaded: <reason>" in `/api/capabilities` and the journal.
- Nothing is mapped.
- A server's absence is already a supported state (Degrade).
- Workers without an engine refuse engine jobs, as on a flavour without `smp-gates`.

**The built-in copy stays the fallback** while a flavour still embeds it.
- Kind 1: a verified store workload replaces the built-in at load.
- Kind 2: the choice is made before `engine_load` (step 3 above).
- **Shipping:** the flavour that takes `smp` drops the engine `include_bytes!` in the same change. That is the point of
  this ADR: the image must not carry the 332 KB.

### D4 — Not in this ADR

- Runtime install without reboot (step c).
- Remove and reload (step d, which needs ADR 0061 D3 free lists).
- Manifest grants.
- Third-party code, a loader inside EL0, Wasm-compiled artifacts (ADR 0067 D6).
- Any change to the frame allocator: load-once at boot needs no free.

### D5 — Gates

| Gate | Pass |
|---|---|
| `[P-wl-load]` | a signed kind-1 workload (el0-harness) and a kind-2 one (engine) in the store are admitted at boot and answer exactly as the built-ins (`[P-harness]`, `[P-smp-simd]` with the loaded copies) |
| `[P-wl-refuse]` | wrong signature, wrong domain tag, old SVN, wrong target, wrong ABI, unknown name, W+X, a segment outside the window, `mem_max` over the window: each refused for the right reason, nothing mapped, the built-in still runs |
| `[P-wl-update]` | a newer version activates on the next boot; a refused or failing one rolls back to the previous slot |
| `[P-wl-fuzz]` | mutated packages and manifests: no panic (`[P-fuzz]` discipline) |
| metal | CM5: the harness and the engine loaded from the store; P3 rows unchanged; size gate shows the payload without the two ELFs |

## Decisions (operator)

1. **Who may sign kind-1 (EL0) workloads.** (a) The vendor root only (HookProbe workloads), or (b) also an owner key for the
   owner's own workloads. Kind 2 is fixed to the boot trust root (D3) and is not part of this decision. This should be the same answer as Neuro R5 (model packages). Recommendation: (a) for this
   ADR. Owner-signed code is a separate ADR with its own threat model.
2. **Acceptance of this ADR independent of ADR 0072 (FP/SIMD for EL0).** Neither admission kind needs an FP/SIMD
   grant: the harness is integer-only, and the engine runs at EL1 on worker cores. Recommendation: accept
   independently.

## Consequences

- **Image budget.** The shipping image stops growing with every server. The worker-core session can implement (a)
  and (b) without embedding the 0.5 MB.
- **Trust surface.** It grows by one domain tag and one admission path that reuses verified pieces. The signing
  policy (Decision 1) is what really changes what can run.
- **Boot time.** Each admitted workload adds a signature verify (≈ ms) and a load. That is bounded by the 1 MiB cap,
  measured in `[P-wl-load]`, and must stay inside HBoot's 15 s trial watchdog.
