# Kernel requests for the unified runtime (KR-1 to KR-3)

> **Status: requests to HomePods, 2026-11-24. They change nothing.** `os/kernel/**` is HomePods-owned and
> was not modified. Evidence is cited against `main` @ `1ce96d52`. Published by operator decision under
> ADR 0067 D12 (2026-11-24). Format follows `docs/research/neuro/12` (requests R0–R9); KR-1
> is that document's R2, restated with current evidence and gates. KR-2 is new.

The target: *a unified, AI-native operating runtime where neural computation, networking, security,
applications and autonomous execution are first-class native workloads.* Networking, security and
autonomous execution already are (or are built and waiting to be wired). Two things stop the other two:

| Workload | What stops it today | Request |
|---|---|---|
| Neural computation | every EL0 server is scalar integer: FP/SIMD traps, so no vector kernel can run | **KR-1** |
| Applications | the EL0 servers are compiled into the image; nothing can be added, replaced or removed at run time | **KR-2** |
| Delegated AI (Conductor C1, ADR 0071) | the delegation signer, its sealed counter and epoch, leases and the ledger exist only as a tested library; the kernel has none of them | **KR-3** |

### HomePods' response (2026-11-24, hookprobe/hookprobe#1580, `docs/design/heqk-conductor-kernel-requests-response.md`)

| Request | HomePods | What it means here |
|---|---|---|
| **R0** | Answered from the CM5's metal `[T0-inv]` inventory: Cortex-A76 r4p1, FP and AdvSIMD (with FP16), **DotProd = 1**, SVE = 0. `CPTR_EL2.TFP`, `CPACR_EL1.FPEN`, `SCTLR_EL1.A` and `HCR_EL2.E2H` are now read by the `t0inv` build. One USB-flashed boot after the 72 h soak reads them | The engine's SDOT kernels (`neuro-kernels`, `neon-proof`) match the silicon. No SVE path is needed |
| **KR-1** | Accepted in principle as a proposed ADR. It takes this request's design, plus two hard rules: a second FP/SIMD grant fails the build until registers are scrubbed when the owner changes, and `SCTLR_EL1.A` is cleared explicitly. It needs the operator's decision and the G46 review. Implementation starts after acceptance, and after the soak | It matches the request, including the alignment rule (Q8_0's 34-byte blocks) |
| **KR-2** | Agreed in this request's order, (a) to (d). The signing policy (vendor root only, or owner-signed third party) is the operator's decision, together with Neuro R5 | It needs an operator decision |
| `el0-harness` behind a feature | Fine, as a bench feature with the size gate and no shipping change, **on request** | **Requested** (below) |
| **KR-3** | Answered 2026-11-24 (the KR-3 section of their response doc): items 1–4 and 6 yes as designed; item 5 (leases in the data plane) needs an operator decision under "observe by default". Order: (1)+(2), then (3)+(4), then (6) | The 72 h soak is done and ADR 0071 was accepted on 2026-12-01 (hookprobe/hookprobe#1839), so both preconditions are met. Item 5 is still undecided |

**KR-1's ADR is 0072** (`docs/adr/0072-el0-fpsimd-grant.md`). HomePods filed it as 0071, which the Conductor ADR
already held (hookprobe/hookprobe#1578), so it was renumbered by operator decision (2026-11-24).

**Request: the `el0-harness` bench feature.** Add `os/conductor/el0-harness` to `kernel/build.rs` behind a bench
feature, as `neuro` was added:
- no shipping change;
- the size gate (`.text` 90,736 B, `.bss` 52,408 B, `.data` 0);
- its address range assigned.

It needs nothing from KR-1, KR-2 or KR-3: zero FP/SIMD instructions and one syscall. It is the first Conductor
code to run on heqk, and the first place to time Ed25519 verification at opt-level "z" on the A76.

None of the requests brings in Linux, POSIX, a filesystem, a dynamic linker or an interpreter. All keep
tensor maths and application logic out of EL1.

---

### Update for HomePods (2026-11-28): SMP worker cores, P5 removed, verified redundancy

Written here because this file is the Conductor→HomePods channel. Nothing below changes KR-1 to KR-3; it changes
their context. **Please answer in your response doc, as for KR-1/KR-2.**

**Operator decisions (2026-11-26, ADR 0071 amendment):**
- heqk-native only. Tier P5 (external API) and P4 (GPU) are removed, and running Claude Code or OpenCode over MCP
  from another host is rejected.
- The outbound TLS client therefore leaves the Conductor's critical path. P0, the native engine, is the only engine,
  and C5 moves up.
- Compute scales out across heqk nodes (P1–P3) by moving requests, not tensors.

**Touched `os/kernel` (operator-merged in #1631, 2026-11-27):** ADR 0060 stage S0a.
- `arch-aarch64/src/smp.rs` and kernel feature `smpboot`: core 0 starts cores 1..n over PSCI HVC as parked worker
  cores that never run kernel code.
- `validate.sh` main run at `-smp 4`, new row `Psmpboot`.
- `smpboot` + `cm5` is a compile error: on CM5, HBoot must start the cores (S0b).
- `smp` deliberately does not enable `smccc`, which would change every gate's exit path.

**Asks:**
1. **KR-1 route for compute.** The first P0 tok/s (ADR 0060 S2) is planned on a compute-role worker core with
   FP/SIMD enabled on that core only; core 0 stays softfloat (ADR 0060 amendment W4, ADR 0072 note of 2026-11-28).
   ADR 0072 stays the route for an EL0 server on core 0. Is that acceptable to you?
2. **Page tables.** TLB maintenance is core-local today (`tlbi vmalle1`, `arch-aarch64/src/mmu.rs:115`). S1 plans
   private, pre-built tables for worker cores rather than changing `mmu.rs`. Tell us if you prefer broadcast
   invalidation (`...is`) in `mmu.rs` instead.
3. **Determinism.** `[P-fleet-exact]` and `conductor_core::quorum` rely on the engine being bit-exact across core
   counts and timings: no nondeterministic reductions in anything that feeds an output hash.
4. **CM5 bench.** S0b (HBoot `CPU_ON` over SMC, stage-2 on every core, `[P-smp-stage2]`) and S1's memory-ordering
   tests need metal. Slots are booked through the operator, following the bench rules (`cm5-relay.py rpiboot`,
   which since 2026-11-29 sends the operator's proven sequence: IN2 is released only after the boot ROM is on USB;
   one runner at a time; one failed entry → stop).

## KR-1 — FP/SIMD for one EL0 server (= Neuro R2)

### Evidence

- No code writes `CPACR_EL1` or `CPTR_EL2`: a search for `cpacr|cptr_el2|fpen` over `os/kernel` finds
  nothing. What the firmware leaves there is not published (Neuro `12` R0).
- The thread frame is 34 words: `x0..x30, ELR_EL1, SPSR_EL1, SP_EL0` (`arch-aarch64/src/thread.rs:3-11`).
  No V registers, no FPCR/FPSR.
- Every crate builds for `aarch64-unknown-none-softfloat` (`.cargo/config.toml:3`,
  `rust-toolchain.toml:11`).
- The gap is known and undecided: `GAP_REGISTER.md:21` CORE-7 ("FP/SIMD traps; frame saves no q-regs;
  leak if FPEN later set") and `:86` XC-8.
- Cost of not having it: integer-scalar GEMV is an estimated 10–30× slower than SDOT (Neuro `08` C1).
  That is fine for the temporal and specialist tiers, and rules out a language model.

### Request (the smallest interface)

1. **A per-server grant.** One EL0 server may be marked `FpSimd` (a static flag at build time is enough
   for the first step; a capability later).
2. **Enable only inside that server's excursion.** On entry to its excursion the kernel sets
   `CPACR_EL1.FPEN = 0b01` (EL0 only); on exit it restores trapping. EL1 never uses FP/SIMD and stays
   softfloat, so a stray vector instruction in the kernel still traps.
3. **State belongs to that server only.** The kernel keeps one save area (V0–V31, FPCR, FPSR: 528 bytes)
   for it. With a single `FpSimd` server and excursions that run to completion, the registers can be saved
   on exit and restored on entry; nothing else can observe them because nothing else has FPEN.
4. **Scrub before anyone else could see them.** If a second `FpSimd` server ever exists, or once ADR 0060
   SMP lands, the kernel zeroes or switches the registers on every change of owner. Until then the rule is
   "one owner, FPEN off everywhere else", which needs no scrub.
5. **Fault containment unchanged.** An FP/SIMD trap in a server without the grant ends that excursion,
   exactly like any other fault today.
6. **Build.** That one server's crate builds for `aarch64-unknown-none` (hard-float). Its ELF is still
   loaded by `elf.rs`, W^X, in its own address space (`el0as.rs`).

Not asked: FP in EL1; lazy trapping schemes; SVE/SME (absent on Cortex-A76); any change to the 33 other
frame words.

### Readouts needed first (Neuro `12` R0: ID registers answered by HomePods on metal, control registers read by `t0inv` after the soak)

`CPACR_EL1` and `CPTR_EL2` as firmware leaves them; `ID_AA64ISAR0_EL1` (DotProd) and
`ID_AA64PFR0_EL1` (FP, AdvSIMD). `hboot/src/t0inv.rs` already has the `mrs` reader; these are a few more
lines there. If `CPTR_EL2.TFP` is set, hboot must clear it for EL0/EL1 or every vector instruction traps
to EL2.

**Alignment (added 2026-11-24).** GGUF `Q8_0` blocks are 34 bytes, so the kernels' 16-byte loads are
unaligned. The granted server's model region and arena must be Normal cacheable memory, and
`SCTLR_EL1.A` must be clear. heqk today ORs M, C, I and WXN into `SCTLR_EL1` (`arch-aarch64/src/mmu.rs`,
`mmu_cm5.rs`) but never writes A, so it keeps whatever firmware left. The request: clear A explicitly in
the same write. The kernels are then built without `strict-align`. With strict alignment the compiler
splits every 16-byte load into 16 byte loads: measured 6.2 instead of 1.4 instructions per multiply-add
(`neon-proof` benchmark).

### Gates

| Gate | Where | Pass |
|---|---|---|
| `[P-fpsimd-align]` | QEMU | the granted server performs an unaligned 16-byte load from its model region without a fault |
| `[P-fpsimd-grant]` | QEMU | the granted server runs a NEON self-test (SDOT dot product, known answer) |
| `[P-fpsimd-deny]` | QEMU | a server without the grant executing one vector instruction faults; the kernel and other servers continue |
| `[P-fpsimd-leak]` | QEMU | the granted server fills V0–V31 with a pattern; afterwards no other EL0 server and no EL1 path can read it (other servers trap; a second granted test server sees zeros) |
| `[P-fpsimd-persist]` | QEMU | the server's registers survive across two of its own excursions with other servers run in between |
| metal | CM5 | the same four; data-plane loop worst gap and the 33-row separation matrix unchanged; excursion round trip within 8% of the current 388 ns (ADR 0067 timing rule) |

### Risk and cost

Medium size, security-sensitive: it touches excursion entry/exit (`excursion_bounded`,
`kernel/src/main.rs:14149`) and the EL0 vectors. The design above avoids the usual risk (lazy-FP leaks)
by never having two owners. Review: `security-auditor` before the shipping flavour takes it.

### What it unlocks

Vector kernels for the specialist tier at once (Neuro N1). A language model additionally needs memory
(ADR 0061), a model region and a loader (Neuro R3–R6), so KR-1 is necessary, not sufficient.

---

## KR-2 — A runtime workload loader

### Evidence

- EL0 servers are built by `kernel/build.rs` (8 `build_el0_crate` calls) and embedded with
  `include_bytes!`. Adding or updating one means a new kernel image and an OTA.
- The artifact store has 10 fixed types, the largest 16 MiB, none for code
  (`kernel/src/artstore.rs:66-77`).
- On CM5 the user window is `2 × 2 MiB` (`arch-aarch64/src/mmu_cm5.rs:74`); ELF segments are capped at
  2 MiB and 8 segments (`kernel/src/elf.rs:61-62`).
- EL0 has no capability syscalls: no retype, mint, map or revoke (`abi/src/lib.rs`). Excursion servers
  hold no capabilities and talk over fixed IO pages.
- Pieces that already exist and are reused, not rebuilt: the bounds-safe static ELF loader with W^X
  (`elf.rs`, `[P-elf]`); one address space and ASID per server (`el0as.rs`, `[P-el0-as]`); hybrid
  Ed25519 + SLH-DSA verification (`boot-abi/src/verify.rs`); signed A/B artifact slots with rollback
  (`artstore.rs`, `[P-artstore]`); fault restart budget and the recovery journal (`superv.rs`); bounded
  excursions (`[P-exc-bound]`).

### Request: load, run and remove a signed workload without a new image

A **workload** is one static, position-fixed ELF for an EL0 address space plus a manifest. No dynamic
linking, no relocation, no interpreter, no filesystem, no `fork`/`exec`, no ambient authority.

1. **Package** (`HQW1`): `manifest ‖ ELF`, signed with the existing hybrid scheme under a domain tag for
   workloads. The vendor root signs HookProbe workloads; whether an owner key may sign third-party ones is
   the same open policy question as for model packages (Neuro `12` R5) and should get the same answer.
2. **Manifest** (fixed layout, bounded):
   - identity: name, version, SVN (rollback floor), target (`cm5-a76`, `qemu-virt`, later `x86_64`), ABI version;
   - memory: code, rodata, data+bss, stack, IO-page sizes — all reserved at admission (ADR 0061 D4), never grown;
   - CPU: excursion budget in µs, and (after ADR 0060) a core role, never DP;
   - grants, each explicit and narrow: which kernel↔EL0 ring or IO page, which topics it may subscribe
     or publish, an optional device-MMIO grant (`el0as::Map::Dev`), `FpSimd` (KR-1). **No network, storage
     or policy capability unless listed**; the default is none, as for `el0-neuro` today.
3. **Store**: a new artifact type `workload` in the A/B artifact store, sized by the manifest, with the
   existing activate / roll back behaviour.
4. **Admission**: verify signature and SVN → check target and ABI → reserve memory or refuse with a reason
   (shown in `/api/capabilities`) → load through `elf.rs` into a fresh address space → register with the
   supervisor.
5. **Lifecycle**: start, stop, restart on fault (existing budget), remove. Stop and remove revoke every
   grant and return the memory; `caps.rs` already implements transitive revoke with unmap and TLB
   invalidation (`[P2-unmap]`).
6. **Address space**: each loaded workload gets its own window. The current `2 × 2 MiB` window is shared
   by all built-in servers by link address; loaded workloads need per-address-space placement so link
   addresses stop being a global allocation (they are already private per ASID since ADR 0065 S0).
7. **Frame allocator**: CM5's pool is a 128 MiB bump allocator with no free (ADR 0061 M3). Loading works
   with it; *removing* and reloading needs frames to be freed, so KR-2's remove path depends on ADR 0061
   D3 (free lists). A first step without remove (load-once per boot) does not.

Not asked: generic Untyped retype for EL0; a general syscall surface; POSIX; containers; running
unsigned code; any loader inside an EL0 server.

### How applications and Wasm fit

- First-party servers (TLS host, LAN services, Neuro, the Conductor harness) become workloads: same
  binaries, delivered as signed packages instead of image contents. The kernel image shrinks and its
  33 KB headroom stops being the limit for every new server.
- Third-party logic keeps the Wasm path (decision #2; ADR 0067 D6): a `.wasm` plus the native artifact
  compiled from it at signing time. The native artifact *is* a workload ELF; wasmi stays the fallback
  and the differential oracle. KR-2 is the loader D6 needs.
- A neural model is not a workload: it is data (an HNX package) admitted to the engine workload. Code and
  models keep one trust root and one admission path.

### Gates

| Gate | Where | Pass |
|---|---|---|
| `[P-wl-load]` | QEMU | a signed workload installs at run time, starts, answers over its IO page |
| `[P-wl-refuse]` | QEMU | bad signature, wrong target, old SVN, W+X segment, oversize, memory not available: each refused for the right reason, nothing mapped |
| `[P-wl-isolate]` | QEMU | the workload cannot read any other server's pages (`AT S1E0R`, as `[P-el0-as]`), and holds no grant its manifest does not list |
| `[P-wl-fault]` | QEMU | a faulting workload is restarted within its budget, then stopped; kernel and other servers continue; journal records it |
| `[P-wl-update]` | QEMU | a newer version activates; a failing one rolls back to the previous slot |
| `[P-wl-remove]` | QEMU | after remove, its grants are gone and its frames are reusable (needs ADR 0061 D3) |
| `[P-wl-fuzz]` | QEMU | mutated packages and manifests: no panic (`[P-fuzz]` discipline) |
| metal | CM5 | load and fault gates; separation matrix and data-plane timings unchanged |

### Risk and cost

Large, and it widens what can run on the device, so the signing policy is the real security decision.
Suggested order: (a) package format, verification and the `workload` artifact type; (b) load-once at
boot from the store (no remove) — this already moves servers out of the image; (c) run-time install and
update; (d) remove, after ADR 0061 D3.

---

## KR-3 — Conductor C1 in the kernel: the delegation signer, its sealed state, leases and the ledger

### Evidence

**What C1 needs is built and tested as a library** (`os/conductor/conductor-core`, ADR 0071 D2, D9):
- the signer (`signer.rs`). It re-checks every rule and never trusts the harness;
- owner-signed pairing records;
- the signed epoch announcement;
- the hash-chained ledger with anchor and power-loss recovery (`chain.rs`);
- the sealed state, the delegation counter and the revocation epoch (`durable.rs`). It uses **the record scheme
  of ADR 0069's `g19ctr.rs`**: two alternating sectors, `magic | value LE64 | sha256`, newest valid wins,
  write and read back before use.

**`conductor-mock/tests/c1.rs` checks:**
- **drift:** the record equals `g19ctr.rs`, byte for byte (the test reads the kernel source);
- **power loss:** at every write, torn at 9 lengths, 324 crash points: no counter is ever handed out twice,
  and no confirmed epoch is lost;
- **the signer on a crashing disk:** counters strictly increase across 10 crashing boots;
- **the kill switch:** it survives a reboot, and the worker then refuses an old capability as `Revoked`;
- **an unreadable store** signs nothing, announces nothing and revokes nothing.

**Today the kernel has none of this.** In C0 the signer runs in the host mock.

### Request (the smallest interface, reusing what exists)

1. **Two DataVolume regions** in the `datavol.rs` registry, in the unused space after `G19Ctr`:

   | Region | Offset | Size | Writer |
   |---|---|---|---|
   | `CondCtr` | 2058 | 2 | delegation counter (record magic `HQCDLG1\0`) |
   | `CondEpoch` | 2060 | 2 | revocation epoch (record magic `HQCEPO1\0`) |

   The same Gate-2 discipline as `G19Ctr` applies: each writer arms only its own two sectors.
2. **One counter mechanism.** Give `g19ctr::{load, advance}` a magic parameter, or link
   `conductor_core::durable` (`no_std`, no allocation, same layout). Either way the kernel keeps one way to
   persist a monotonic value, and the drift test keeps the two copies equal until HomePods picks one.
3. **The delegation key.** Derive it as `HKDF(SRK, "HQ-conductor-delegation-v1")`, the same pattern as the
   owner journal's `"HQ-owner-journal-v1"`. Derive the cache-salt key the same way
   (`"HQ-conductor-salt-v1"`).
   - The keys stay in EL1, and no EL0 server ever maps them.
   - They are separate from the Noise static key, the image trust root and the owner keys (ADR 0071 D2).
4. **One EL1 service, `conductor_sign`.** Its input is the harness's `SignRequest` (the existing
   `conductor_core::abi` encoding). Its output is the 397-byte signed capability, or a refusal code. The
   kernel runs `Signer::sign` with:
   - the pairings and owner policy from the **owner policy journal** (ADR 0055). A pairing is an owner-signed
     record; a new record kind, not a new store;
   - the sealed state from (1).

   The harness's only new syscall is this one.
5. **Leases in the data plane** (the decision is built and red-team tested: `conductor_core::lease`, `tests/c2_lease.rs`; lift it like the signer). On `StartLease { tier, until, egress_policy_id }`, the worker's compute segment
   may reach only that policy's destinations until `until`. At expiry, on `EndLease`, or when the kill switch
   bumps the epoch, the kernel closes every path. A frame from the worker outside its lease is dropped,
   recorded as evidence, and suspends the worker.
6. **The ledger in the evidence log.** Conductor records (`ledger::Record`) become a record type in the existing
   sealed evidence log (`fslog`, ADR 0066 export), not a separate store. The chain and anchor of `chain.rs`
   become a check on top of the log's own sealing.

### Gates

| Gate | Where | Pass |
|---|---|---|
| `[P-cond-ctr]` | QEMU | the record layer on an in-memory disk, like `[P-g19ctr]`: fresh = 0, strictly increasing, alternating sectors, a torn newest falls back, a refused write hands out nothing; the same for the epoch |
| `[P-cond-sign]` | QEMU | the EL0 harness gets a signature only through `conductor_sign`; the delegation key is not mapped to any EL0 server (`AT S1E0R`); a request for an unpaired worker, a disallowed class or a wrong egress policy is refused |
| `[P-cond-lease]` | QEMU | a worker frame to a destination outside its lease is dropped and recorded; the lease ends at expiry and at the kill switch |
| `[P-cond-ledger]` | QEMU | delegation records land in the evidence log; edited, removed or reordered records are detected |
| metal | CM5 | power-cycle on the relay rig, as the ADR 0069 evidence did: counter and epoch durable across reboot and power cut; no counter reused; a recorded capability replayed after reboot refused by the worker; data-plane timings and the 33-row separation matrix unchanged |

### Risk and cost

- **Small and local:** two regions, one EL1 service, one record kind each in the journal and the evidence log.
  The data-plane lease is the part with real risk: it touches enforcement, so it needs the separation-matrix
  gate.
- **Review:** `security-auditor` reviews the key derivation and the service before the shipping flavour takes
  it.

### What it unlocks

C1's gate (ADR 0071): no unauthorized execution or replay, and ledger integrity across power cycles. Then C2,
a P1 heqk worker on the owner's LAN.

## KR-4 — Build the worker engine without `strict-align`, and clear `SCTLR_EL1.A` on worker cores (2026-12-03)

> **Done by HomePods on 2026-12-03 (#1921), all three items, and measured on the CM5:** the reference job fell
> from 494.5 s to 225.3 s with a byte-identical answer; 768 → 244 ms per answer token, 5,045 → 2,577 ms per
> prompt pass (`docs/design/metal-evidence/20261203-model-kr4-metal.md`). The kernel's build gate counts byte
> loads in the engine's `.text` (1,230, bound 2,000; 4,809 with the flag). The text below is the request as made;
> its prediction of 175 ms per token was 1.4× too fast.

**This is the gap between the CM5 and what an A76 can do: the A76 cost model, run on the code as the device
builds it, predicts the CM5's measured answer speed within 1%.** The fix is a build flag and one register bit,
both on the kernel side.

### Evidence

- `os/kernel/worker-engine/.cargo/config.toml` builds the engine for `aarch64-unknown-none` with no `rustflags`.
  That target's default features are `+v8a,+strict-align,+neon` (`rustc --print target-spec-json`).
- Under `strict-align` the compiler may not emit an unaligned load. Every 16-byte NEON load in the engine
  (`vld1q_u8`, `vld1q_s8`: an align-1 vector load) becomes 16 byte loads and their merges. The kernels are built
  from such loads.
- **Measured on the build host by adding only that flag** (`RUSTFLAGS="-C target-feature=+strict-align"`, same
  source, same CM5 candidate file, the same answer bytes):

| | Default build | With `+strict-align` | Factor |
|---|---|---|---|
| One answer token (short context) | 61.9 ms | 208.0 ms | 3.4× |
| One prefill pass | 471 ms | 929 ms | 2.0× |
| `kqp::neon::group_q4k_multi`, instructions | 248 | 801 | 3.2× |
| `kqp::neon::group_q6k_multi`, instructions | 522 | 1,828 | 3.5× |
| `kqp::group` (the single-column kernels), instructions | 630 | 2,533 | 4.0× |
| `gemv_q4_group`, instructions | 65 | 308 | 4.7× |

- In `group_q4k_multi` the difference is 224 more `ldrb` and 196 more `orr`: the byte loads.
- **The A76 cost model on the device's code** (`llvm-mca -mcpu=cortex-a76` over the compiled inner loops; the
  same method predicted the build host's speed within about 10%):

| Inner loop | Default build | With `+strict-align` | Factor | Predicted on the A76 at 2.4 GHz | CM5 measured |
|---|---|---|---|---|---|
| `Q4_K`, one column (the answer phase), 256 MAC | 55 cycles | 242 cycles | 4.4× | 175 ms → **770 ms** per answer token | **767 ms** |
| `Q4_K`, batched (prefill), 256 MAC per column | 46 cycles | 109 cycles | 2.4× | 1.65 s → **3.9 s** per pass | 5.0 s |
| `Q6_K`, one column, 512 MAC | 177 cycles | 708 cycles | 4.0× | | |
| `Q6_K`, batched, 512 MAC per column | 104 cycles | 230 cycles | 2.2× | | |

- **It fits the shape of what the CM5 shows as well as the size.** The answer phase is hit harder than prefill,
  here (3.4× against 2.0×) and in the model (4.4× against 2.4×); on the CM5 the answer phase is further from
  the build host than prefill (14.2× against 9.2×). The batched kernels load the weights once for 16 columns,
  so they have fewer loads per multiply-add.
- **It also explains `[P-smp-simd]`.** `dot_neon` and `dot_sdot` in `worker-engine/src/main.rs` load with
  `vld1q_s8`, so under `strict-align` each iteration is 32 byte loads around one `SMULL` or `SDOT`. That is why
  NEON is no faster than scalar there (1.34 against 1.62 G MAC/s).
- **This was asked once, for another route.** KR-1 above (2026-11-24) says "`SCTLR_EL1.A` must be clear" and "the
  kernels are then built without `strict-align`", for an FP/SIMD server on core 0. The route changed to worker
  cores (ADR 0060 S2) and the build rule did not move with it. I should have repeated it for the worker engine
  when S2 was built; I did not.
- Public figures say what the core can do: llama.cpp on one CM5 core runs a 2.6B `Q4_K_M` model at 4.5 tokens/s
  (element14 road test); the Conductor's engine runs a 1.7B model at 1.3.

### Request

1. **`worker-engine` is built with `-C target-feature=-strict-align`** (in its own `.cargo/config.toml`, so the
   nested build picks it up). Nothing else in the kernel changes its flags: core 0 and the EL0 servers stay as
   they are.
2. **`SCTLR_EL1.A` is cleared on every worker core, explicitly.** `mmu_cm5.rs` ORs M, C, I and WXN into
   `SCTLR_EL1` and never writes A, and a worker copies core 0's value. With A set, the unaligned loads the
   engine will then make fault. `t0inv` reads the bit (`r0.sctlr_el1.a`); the value is not in the evidence
   notes, so clear it rather than rely on it. The model window and the arenas are Normal memory, where an
   unaligned access is legal with A clear.
3. **A gate so it cannot come back.** Either of:
   - `[P-smp-simd]` also times `job::path::SDOT` on the largest shape and requires it to be several times the
     scalar figure (on QEMU as a ratio of instructions under `-icount`, on metal as time);
   - or a build check that counts `ldrb` in the engine ELF's `.text` and fails above a small bound.

### What I expect, and what I do not know

- From the cost model: about 175 ms per answer token and about 1.7 to 2.2 s per prefill pass on the A76, so
  about 2.5 to 3 minutes for the golden job instead of 8.2. **This is a prediction, not a measurement.** The
  model was within 1% on the answer phase and 22% optimistic on prefill for today's build.
- The answer bytes do not change: the arithmetic is the same.
- It does not need the PC-sample histogram, but that run on the same image would confirm it: under
  `strict-align` the samples sit in the kernels' load sequences.
- If you would rather not change the flag, the alternative is on my side: every load in the kernels through
  inline assembly. It needs A clear as well, costs the compiler's view of those loads, and I would not choose it.

## KR-5 — One job on two worker cores (2026-12-03)

> **Kernel side landed the same day (HomePods, #1936, bench feature `enginepair`):** op `ENGINE_HELP` (0x0103) on
> the helper core, `engine_infer_kept_mate` on a lead whose environment carries a mate word, `smp::pair_workers`
> before the workers start. The mate is one zeroed page, which `Mate` now promises is a valid empty slot
> (`repr(C)`, `neuro-kernels/tests/pair.rs`). The helper's stop flag is its own cancel word, set by core 0 on
> the lead's `Done`. **Run on a CM5 on 2026-12-03 (#1947): PASS, 140.1 s against 225.0 s on one core (1.60×),
> the same 586 bytes, 49,667 halves run by the helper.** Per prompt pass 1,585 ms, per answer token 158 ms. That
> image had the matrix halves only; attention sharing (#1944) is not measured on a device yet.
> **Since 2026-12-03 evening attention is shared too** (half of the columns in a prompt pass, half of the heads
> for one column). It needs nothing new from the kernel: the helper's scratch is a buffer of the lead's arena
> that is idle during attention, and 512 bytes on the lead's stack. Build host: the same 586 bytes, 35–37 s
> against 57–62 s for one core (1.6–1.7×; 1.4–1.5× with the matrix products alone). Estimate for the CM5:
> about 1.6×, about 140 s for the reference job. The helper now runs about 56,700 pieces for that job, not
> 49,800. The lead's stack use on the host rose by 720 bytes (entry: 10,408 of the 12,288 budget).
> **Since 2026-12-04 a lead can have up to two helpers (the four-core plan's M1.2).** `Mate` is 32 bytes: slot 0
> at offset 0, the helped count at 8 (unchanged), the count of helpers serving at 12, slot 1 at 16, a reserved
> zero word at 24; all zero is still an empty `Mate`. The entries are unchanged: every helper calls
> `engine_help(mate, its own cancel word)` and maps what the one helper mapped. Helpers have no index; the lead
> cuts each product and each attention step into one part per core serving at that moment, and takes back
> any part nobody started. Build host, reference job, same 586 bytes, on a quiet machine after the scalar steps
> were shared out too (SwiGLU, input quantising, column norms; 2026-12-04): one core 49.0 s, two cores 25.7 s
> (1.9×), three cores 18.4 s (2.7×). If a helper is reset while inside `engine_help`, zero the mate page before the next job (its
> "serving" count would stay one too high: answers stay right, the split becomes uneven).
> **Measured on the CM5 with three cores (HomePods, 2026-12-04, #1970):** 101.5 s with the engine of #1965 and
> **94.3 s** with the engine of #1969, against 225 s on one core and 140.1 s on two; the same 586 bytes each
> time. Prompt phase 65.6 s (937 ms per pass), answer phase 28.6 s (6.4 tokens/s). The answer phase is the same
> on two and three cores: it reads all 1.1 GB of weights per token and is bound by the board's memory.
> **One thing this request got wrong:** item 2 below names the model region and the lead's arena. The helper
> also needs the lead's **stack**, read-write: the posted closure, the matrix halves' descriptors and the
> result flag it writes live in the lead's frames. HomePods saw that and map it.

**Asked by the operator on 2026-12-03 ("build it"). The engine side is on main; nothing changes for a kernel
that does not use it: `engine_infer_kept` and `InferArgs` are as they were.**

### What the engine does

Each matrix product of the model is cut by rows at a group of four (`neuro_kernels::kqp::split_rows`, the packed
`Q4_K` / `Q6_K` layout). The lead core computes the upper half and the helper core the lower half, into the
lead's own output buffers. A row's value does not depend on who computes it, so the answer bytes, the counters
and the kept cache are those of one core. Attention, norms and the decoding stay on the lead.

The two cores meet in one word, `neuro_kernels::pair::Mate` (one `AtomicPtr`, no lock, no allocation, no
kernel call). The lead posts the lower half, computes the upper half, then takes the lower half back if nobody
started it, or waits until the helper has finished it. So:
- no helper, a late helper, a helper that stops: the same answer, only slower (down to one core's time);
- nothing is shared between jobs: the slot is empty whenever the lead is not inside a product.

### The two entries (`conductor_engine_entry`)

```rust
pub unsafe extern "C" fn engine_infer_kept_mate(args: *const InferArgs, kept: *mut Kept, mate: *const Mate) -> u32;
pub unsafe extern "C" fn engine_help(mate: *const Mate, stop: *const AtomicBool) -> u32;
```
- `Mate::new()` is `const`: a `static` in the worker engine image, or a word in memory both workers map.
- The lead worker calls `engine_infer_kept_mate` exactly as it calls `engine_infer_kept` today, plus the mate.
- The helper worker calls `engine_help`. It returns `OK` soon after `*stop` is set (it reads the flag between
  halves; a half is milliseconds to a few tens of milliseconds on the A76). Order does not matter: the helper may start before or after
  the lead, and may be stopped and started again during a job.

### What it needs from the kernel

1. **A job that owns both compute workers.** An `ENGINE_HELP` op (or a flag on `ENGINE_INFER`) that puts core 3
   in `engine_help` while core 2 runs the job, and sets `stop` when the lead's `Done` arrives.
2. **The helper sees the lead's memory at the lead's addresses:** the model region (read) and the lead's
   arena (write: the lower halves of the outputs, and read: the quantised activations). The helper uses no
   arena, model handle or result window of its own. Workers copy core 0's translation regime today, so this
   may already hold; it is a promise the entry now depends on.
3. **FP/SIMD on and `SCTLR_EL1.A` clear on the helper**, as on the lead (KR-1, KR-4).
4. **The deadline covers both.** Once the helper has started a half, the lead waits for it without a bound. A
   helper core that faults inside a half leaves the lead waiting; core 0 must then end the job by its
   deadline and reset both workers, as it does for a lead that hangs. Cancel is unchanged: the lead reads it
   after every pass.
5. **Stack.** The helper runs only the kernel's group functions and a closure: less than the lead's matrix
   product, which is inside the 12 KiB budget (`the_engine_job_fits_a_worker_core_stack`).

### What it costs

- The board runs one explanation at a time instead of two. At about three explanations a day that is free.
- Both worker cores are busy for the job, and the helper spins between halves (about a third of the time).
- The weights are read by two cores at once: the packet-path measurement during a job (still not done)
  matters more with this than without.

### Expected, and what is measured

On the CM5 the two packed kernels are 68% of a prompt pass and 65% of an answer token (your KR-4 histogram),
so two cores should give about **1.5×: the reference job in about 150 s instead of 225 s**. That is an
estimate from the shares; an earlier note of mine said 1.6–1.8×, which was too high. On the build host the
reference job gave the same 586 bytes with one and with two cores in six runs of six (`hnx-lm entry
--cores 2`); the helper ran about 49,000 of 49,841 halves. Time in the same process, two cores then one:
43.5 s against 63.6 s, 43.8 / 63.2, 42.9 / 64.2, 44.2 / 61.2, 38.7 / 53.9, so **1.4–1.5×** on that host.
The host was under another user's load (load average 9 to 30), so the absolute times are not figures to quote.

**Bench row asked:** `[P-model-real]` with the helper on core 3: the time, and the answer byte-identical.

### Tests (host)

`neuro-kernels/tests/pair.rs` (each piece once: no helper, a steady one, one in bursts, a second lead),
`neuro-kernels/tests/kqp.rs` (cut matrices equal the reference), `neuro-lm/tests/qwen3_kq.rs` (logits and
cache, scalar and NEON, three kinds of helper), `neuro-gguf/tests/gguf.rs` (a session's tokens),
`conductor-mock/tests/p0_worker.rs` (the two entries: same result block and kept cache, null pointers refused).

## KR-6 — Two models resident, one arena (operator decision, 2026-12-04)

**Decided by the operator on 2026-12-04:** on the 4 GiB CM5 the explainer (ftFg) and the investigation model
(ftM) are both loaded, and they take turns in one arena. The alternatives (swapping the model per
investigation, run-time adapters, investigation off the device, a larger board) are not the direction.

### What the engine already does (nothing new is needed in it)

Both models have the same dimensions, so the same arena size (473.6 MiB at context 4,096) and layout. One arena
and one `Kept` block serve both: the block names the model its cache belongs to (address, length, sampled
bytes; #1945), so the engine starts from an empty cache when the other model takes the arena, and reuses the
cache when the same model comes back to it unchanged.

Run on the build host with the two CM5 files (`hnx-lm entry --hnx <ftFg> --with-inv <ftM>`), one arena, one
kept block; every answer equals the one that model gives alone from an empty cache:

| Step | Model | Prompt passes | Prompt tokens not fed again | Answer tokens | CM5 estimate, one core / two cores |
|---|---|---|---|---|---|
| Explain | ftFg | 70 | 0 | 184 | 225 s / 140 s |
| Investigate, call 1 | ftM | 76 | 0 (the arena held the other model's cache) | 22 | 201 s / 124 s |
| Investigate, call 2, after the tool's result | ftM | 3 | 1,190 | 18 | 12 s / 8 s |
| Explain the same window again | ftFg | 70 | 0 (dropped at the switch) | 184 | 225 s / 140 s |
| Explain once more | ftFg | 1 | 1,114 | 184 | 47 s / 31 s |

The estimates use your measured per-pass and per-token times (#1921 for one core, #1947 for two). None of
this ran on a device.

### What it needs from the kernel

1. **Two model windows.** Two HNX files admitted and resident at once, each verified as today. Each is
   1,155,242,240 B on the volume (1,102 MiB in memory). The model volume holds both, with A/B halves as you see fit.
2. **Which model a job runs on.** The op can decide it: `ENGINE_INFER` (0x0100) on the explainer's window,
   `ENGINE_INVESTIGATE` (0x0102) on the investigation model's. The engine does not check that pairing; a
   wrong window gives a model's honest answer to a prompt it was not trained for, so the binding belongs in
   the executive, from the two files' signed headers (their `model_id` differ).
3. **One arena, one `Kept` block per worker.** Zero the block when a window is loaded or the arena is granted,
   as today. Do **not** zero it between jobs on different models: the engine decides.
4. **Memory.** 2 × 1,102 MiB + one 474 MiB arena = 2,678 MiB, against 1,536 + 2 × 474 = 2,484 MiB reserved
   today: 194 MiB more. A window need not be physically contiguous; the engine reads one virtual range.
   - If the 194 MiB are not there: both files have the same layout and the embedding lies at the same payload
     offset, so with Neuro's ftM re-quantised from its `Q8_0` about 120 of the 551 two-MiB segments have equal
     Merkle leaves in both files. One physical copy mapped into both windows brings the total to about
     2,430 MiB. That form of ftM is not gated yet (Neuro: one run), so say so before relying on it.
5. **With the pair (KR-5):** the helper maps both windows, read-only, at the lead's addresses.

### What it costs

- An investigation's first call always starts from an empty cache (about 200 s on one core, about 125 s on
  two), and the explanation after an investigation starts from an empty cache too.
- One job at a time on the board, as with KR-5.

### Done on the CM5, and the role in the signed header (2026-12-04)

**`[P-model-two]` PASS on the CM5 (HomePods, #1976, bench `modeltwo`):** ftFg in window 1, ftM in window 2, one
474 MiB arena on core 2 with cores 3 and 1 helping. Explain 93.3 s (586 B), investigation first call 75.0 s
(85 B), and back, three times; every answer byte-identical to the build host's.

**A model can state its role in its signed header** (asked by HomePods, so that the binding does not rest on
which volume a file was put in). Two bits of `Manifest::required_features`, which the signature covers and
`Loader::open` already checks against the platform:

| Bit | `neuro_hnx::feature` | The model was gated for | Worker op |
|---|---|---|---|
| 8 | `TURN_EXPLAIN` | the explainer's turn | `ENGINE_INFER` 0x0100 |
| 9 | `TURN_INVESTIGATE` | the investigation turn | `ENGINE_INVESTIGATE` 0x0102 |

- **How the kernel uses it:** the platform that opens a window for an op offers that op's bit
  (`conductor_engine_entry::turn_feature(op)`) in `Platform::features()`. The loader then refuses a model signed
  for the other turn with `Refusal::Features`, before any segment is read. No new header field, no new
  refusal, no change to `Header`.
- **A model with neither bit** states no role and loads anywhere, as every file did until today. A platform that
  wants a stated role checks `neuro_hnx::feature::turn(manifest.required_features)`.
- **Today's worker platform offers no feature (0),** so a role-signed file is refused by today's kernel until
  the window's platform offers the bit. Nothing changes for the files on the board now.
- **The two CM5 files re-signed with their roles** (bench test key, `hnx-lm pack --role explainer|investigation`):
  the payload is byte-identical to the files you have; 65 bytes of the 17,954-byte prefix differ (the feature
  word and the signature). So a role-signed file is the new prefix followed by bytes 17,954 onward of the file
  on fortress001.

  | Prefix (17,954 B) | SHA-256 | Whole file SHA-256 |
  |---|---|---|
  | `ftFg-q4km-4096-cm5-explainer.prefix` | `187eb74a7a31dbd94bb501718e38803f2964276b220a95094c0dc2d0f5a8f492` | `ce061ecbe965b12377898f3eb981b251eab48c6bf318a0b95919447c9a622810` |
  | `ftM-q4km-4096-cm5-investigation.prefix` | `7095bfe6e90ec9e7448f736793c8ec90ed87b7686499fa9021bd8e3bbfbbea2a` | `698383c8537f84ccbfbccde2effabcdc75bc9c0ce0f9d7544cc11f7532afd4e8` |

  On the build host each loads for its own turn and is refused for the other (`hnx-lm entry --role ...`).
- Tests: `neuro-hnx/tests/hnx.rs`, `a_model_signed_for_one_turn_loads_only_where_that_turn_runs` (each window,
  no window, no role, both roles, a forged role breaks the signature, an unknown bit is refused).

### Bench rows asked, when it exists

`[P-model-two]`: both windows admitted; the explainer's golden answer (586 B) and the investigation's first
call (85 B: `<tool_call>` `lookup_reputation` on `R1`) byte-identical to the build host's, in that order and
back again, in one arena.

## KR-7 — The kernel hashes the model's segments itself (asked by HomePods for M1.4, 2026-12-04; done on the Conductor side)

`neuro_hnx::Loader::accept_hashed(index, region_len, leaf)` is `accept_in_place` for a caller that computed the
segment's leaf hash itself: SHA-256 over one zero byte and then the segment's bytes (RFC 6962, `leaf_hash`).
The loader makes the same checks (a failed load, the region's size, the index, a duplicate), compares `leaf`
with the table under the verified signature, and a mismatch fails the load for good. Which digest is accepted
is still decided in the loader; only who runs SHA-256 over the bytes moves.

- **The caller's promise:** `leaf` was computed from the bytes that are in the region now and stay there.
- **Not offered, on purpose:** the table's leaves (`leaf_at`). With them `accept_hashed(i, len, leaf_at(i))`
  would accept anything, and a mistake of that kind would not show in any gate.
- **The zero byte matters:** plain SHA-256 of the segment is refused (tested).
- Tests: `neuro-hnx/tests/hnx.rs`, `segments_hashed_by_the_caller_are_checked_against_the_signed_table`.
- **On the CM5 (HomePods, #1978):** the model verify went from 7,982 ms to 752 ms with the SHA2 instructions on
  core 0; a flipped byte is still refused. Read and verify are 25.4 s per model with the shipped eMMC mode.

## KR-8 — What "the model" in a job and a capability is on a device (2026-12-04)

**Agreed by HomePods, 2026-12-05:** `model_digest` is `Loader::model_digest()` and nothing else. When `jobissue`
is wired to the two windows, each job carries its own window's digest.

**Found while checking the two-model path; nothing is broken today.** A job (`JobSpec::model_digest`) and every
capability made for it (`Capability::model_digest`) name a model in 32 bytes, and a node refuses a model it does
not serve (`conductor_p0::code::MODEL`; your `RingExecutor::serves`). What those 32 bytes are on a device was
never written down: the gates use a recorded constant, and so did the build host's job path until today.

### The definition

`model_digest` is **`neuro_hnx::Loader::model_digest()`: the digest the model file's signature was verified
over** (`Header::signed_digest`). It covers the whole signed header: model id, version, signed role, manifest,
licence, evaluation report and the Merkle root of every payload byte. Two files share it only if they are the
same signed model.

What that buys, with two models on one board and model updates over time:
- a capability made for the explainer cannot be served by the investigation model, or the reverse;
- a capability made before a model update cannot be served by the model after it (the version and the Merkle
  root are in the name), so a recorded call cannot be replayed onto new weights;
- with a signed role, three things must agree for a call to run: the capability's op, the role bit of the
  model in that window, and the capability's model name.

### What it needs from the kernel

1. `jobissue::issue(.., model, ..)` gets the name of the model the job's turn runs on: the explainer window's
   for an explanation, the investigation window's for an investigation. The kernel has both: it is the digest
   it already passed to its signature check when it opened each window.
2. Each window's node serves exactly that name (`RingExecutor::serves`).
3. Nothing in the engine entry changes: the entry does not see capabilities.

### The names of the four CM5 files (bench test key)

| File | Signed role | `model_digest` |
|---|---|---|
| `ftFg-q4km-4096-cm5.hnx` | none | `7b8a65b6d711666f8fac5e3aa170ce1b78e9d6254ec71a3b0df29cc6db1286a3` |
| `ftFg-q4km-4096-cm5-explainer.hnx` | explainer | `c040558c714d56464da12e7b4d6e533529a33e089683e4b60ee7032219e2f785` |
| `ftM-q4km-4096-cm5.hnx` | none | `e22ae2875994623856688e1bc71ec66c0b23253229bbc11c399e204d924cdb84` |
| `ftM-q4km-4096-cm5-investigation.hnx` | investigation | `e4821cc5145a37acf6d76d7f493bbd8b06d9ba368f7d07cadd35eb3aced141e8` |

`hnx-lm` prints the name when it loads a file. A file signed with the vendor key has another name than the
same model under the bench key: the name is of the signed file, by design.

### On the build host

`hnx-lm job` now names the model this way in the job and in the node (it used a constant). One whole job on
the role-signed explainer file: verifier `Valid`, 4 ledger records, lease opened and closed. Test:
`neuro-hnx/tests/hnx.rs`, `a_models_name_is_its_signed_header_digest` (the same file gives the same name;
other weights, a later version, another id, either role and another evaluation report each give another).

## KR-9 — A shipped model: the trust policy that is not the test key (asked by HomePods, 2026-12-05)

HomePods asked, for shipping the engine job: which root signs a shipped model, and where the kernel reads its
public key. The policy exists in `neuro_hnx::policy` since 2026-12-01 and was never asked of the kernel; this is
the request, with what was missing built (release signing with real keys, model lines) and with the parts that
are the operator's decision marked as such.

### The answers, as proposed

1. **A shipped model is signed by a model-signing key pair of its own: hybrid, Ed25519 and SLH-DSA-SHA2-128s,
   both legs.** Not the boot or image root. A model signer then cannot sign an image, and an image signer cannot
   sign a model. **Decided by the operator, 2026-12-05.**
2. **The kernel reads the two public keys from its own image** (32 + 32 bytes, compiled in). The image
   signature covers them, so they are rooted in the boot chain and an OTA can rotate them. No key lies on the
   model volume or in a model file.

### What a release device checks, in one value

`neuro_hnx::policy::ModelPolicy { channel: Channel::Release, .. }` as the `Platform` of `Loader::open`, in place
of today's `KernelModelTrust`:

| Field | A release kernel passes |
|---|---|
| `target`, `engine_abi` | as today |
| `features` | the cores' features and the turn bit of the window (`turn_feature(op)`), as since #1981 |
| `licences` | `OPEN_WEIGHT_LICENCES`, or the product's list |
| `floors` | one `Floor { model_id, min_svn }` per model line, from the sealed store |
| `verify` | a function that returns true only if **both** legs verify under the model-signing public keys |

What the policy then enforces, with no further code in the kernel:
- only the hybrid scheme; an Ed25519-only signature, however valid, is refused (`Refusal::Signature`);
- the message is `RELEASE_TAG ‖ header digest` (`hookprobe/model-release/v1\0`); a signature made under the
  test tag does not verify;
- a model whose id is not one of the device's lines is refused (`Refusal::Rollback`), and so is a version
  below the line's floor;
- the role, the target and the licence, as on the test channel.

**The `verify` function, exactly:** Ed25519 over `Signed::message` (59 bytes); SLH-DSA-SHA2-128s over the same
59 bytes with the FIPS 205 context **`HEQK-MODEL-v1`** (`policy::RELEASE_SLHDSA_CTX`). That context is not the
boot chain's `HEQK-BOOT-v1`: a boot signature does not verify as a model's even under the same key (tested).

### Model lines (new, and needed for a rollback floor to mean anything)

`hnx-lm pack` took a model's id from the source file's hash. Every fine-tune then had a new id at version 1,
so a floor could never compare two versions of "the explainer". A release file now carries the id of its
**line**; a new fine-tune is the same id at a higher `model_svn`.

| Line | `model_id` (16 bytes; SHA-256 of `hookprobe/model-line/v1\0` ‖ name, first 16) |
|---|---|
| `explainer` | `08c0c54a4bdadb56f70c456c3cf676f0` |
| `investigation` | `873574a76aef6fc205568986076132e2` |

These two never change (a test pins them). After a newer version has answered one job on the device, the
kernel raises that line's floor (`policy::raise`) and writes the table back; never before, so a bad update can
still be replaced by the model before it. A model's name in a job (`model_digest`, KR-8) still changes with
every version.

### The install lock stays what it is

**Changed 2026-12-24 (HomePods #2820, #2850, record #2853):** on CM5 builds `HQMSIG1` is no longer checked
under the boot root. It is checked under a dedicated model key in the kernel's slot (`kernel/src/trustkeys.rs`,
`MODEL`, fingerprint `aaf1cf65…79eb17`), and a package signed under the boot root is refused at once. QEMU
builds read the slot as empty. Whether that pair is also the pair of answer 1 above (the release signature
inside the file) was decided by the operator the same day: one pair for now (posted on #2856). The two signatures stay two checks, because the release leg's
message and SLH-DSA context (`HEQK-MODEL-v1`) are its own. The paragraph below is the text of 2026-12-05.

`HQMSIG1` (`hal::modelsig`, `heqk-sign model`) is the boot root's signature over a model container for an
upload: "this vendor authorises this generation on this volume". The release signature inside the file says
"this is a HookProbe model of this line, version and role". They are independent, and **a shipped
device requires both (decided by the operator, 2026-12-05).**

### Decisions for the operator (two are taken; the ceremony is open)

| | Proposed | The alternative |
|---|---|---|
| Who signs a model | **Decided 2026-12-05: a model-signing key of its own, held apart from the boot root** | not taken: the boot root signs models too |
| Both locks in shipping | **Decided 2026-12-05: the file's release signature and `HQMSIG1`, both** | not taken: `HQMSIG1` alone |
| How the ceremony signs | offline, on the 59-byte request (`hnx-lm pack --release-detached`, then `attach-sig`), so the secret keys never meet the 1 GB file or the build host | `hnx-lm pack --release KEYDIR` on a host that holds the keys |

### What is built on the Conductor side (build host only; no device crate changes but one constant)

- `tok_build::release`: key generation, the two legs, the verifier, the line ids. The SLH-DSA implementation is
  `fips205` 0.4.1, the version the kernel verifies with.
- `hnx-lm model-keygen DIR`; `hnx-lm pack --line L --role R --svn N --release KEYDIR`; the detached form
  (`--release-detached` writes `FILE.sigreq`, `sign-req` rehearses a ceremony, `attach-sig` checks both legs
  before it writes); every host command takes `--release-keys DIR [--min-svn N]` and then opens a file exactly as
  a release device would.
- Tests, with real keys (`tok-build/tests/release.rs`): the line ids; a release file opens for its line and
  turn and under nothing else (other turn, floor above it, another signer, an id that is no line); the test
  tag, the boot context, the bare digest and an empty signature are refused; one good leg is not enough.
- The two CM5 models as release files under a **bench release key** (not the vendor's), version 2 of their lines:

  | File | Prefix (25,810 B) SHA-256 | Whole file SHA-256 | Name in a job |
  |---|---|---|---|
  | `explainer-v2.hnx` | `8274c187c4987dcf7679348c263f1a6757dd9314b4b1006073e541450f8a7537` | `ca7ea481aeede578bd5a549155a48d9254b0baac58ea66018c8da2358b83ba2e` | `fdc880d1…2fff7228` |
  | `investigation-v2.hnx` (signed through the detached form) | `d8b75c587fb6c766a835e9ed760184ef5d0692fba3ceb767df358344ec72d771` | `940cacdd55bd6e18a0daa0a9330cf5bb4dbb9f4c94e7b00a358b92acfe8684b1` | `fe3e55c5…5da3969d` |

  The payloads are byte-identical to the files on the bench (the prefix is longer: 25,810 bytes with the
  7,920-byte hybrid signature, against 17,954). Bench release public keys: Ed25519
  `4073f569acc01d209690fde2b1fd6f9f6fbc5dc16ef1f9587859e4cd3fb30278`, SLH-DSA-SHA2-128s
  `b596d6588ff5a4fe2c6290eddd0604bab5e38bc8c6f06bd287ec97147dde1c01`.
- Checked on the build host with those files: each opens for its own turn under the release policy; refused
  for the other turn (`Features`), with the floor at version 3 (`Rollback`), under another model key
  (`Signature`); a test-signed file is refused by the release policy and a release file by the test policy.

### The notice beside a release file (2026-12-07, build host only)

`hnx-lm pack` writes `FILE.NOTICE`; `tok_build::notice::check` is what a release checker runs on it. The
device does not read it and it adds no trust. Whoever copies a model onto a device's model volume copies the
notice with it; whether the volume keeps it or the image's notices page shows it is release engineering's.

### What it needs from the kernel

**Agreed by HomePods, 2026-12-05,** and to be built by them in this order: an SLH-DSA verify call that takes the
context; the release policy behind a feature, with the two public keys read at build time (no key, no release
build with the engine job); the floor table as two `min_svn` numbers in a new version of the anchor record
(old records read as 0); the QEMU refusals. Their tool makes the gate models with a key pair generated for
the gate build, so no release key is needed for CI.

1. A release flavour's model trust is `ModelPolicy { channel: Release }` with the `verify` above; the test
   key and the test tag are compiled into bench and gate images only.
2. The two public keys in the image, and a per-line floor table in the sealed store (two entries).
3. A QEMU gate with a release-signed gate model of each line and the refusals above; the build-host tool can
   make those files (`tools/build/worker-engine-model` would call `tok_build::release`, or use files I supply).

## Order and what needs no kernel change meanwhile

1. R0 readouts: ID registers done (DotProd = 1, SVE = 0); control registers after the 72 h soak (one `t0inv` boot).
   Meanwhile: the `el0-harness` bench feature.
2. KR-1: the operator accepts ADR 0072, then the QEMU gates, the metal gates and the G46 review.
3. KR-2 (a) and (b).
4. ADR 0061 D1–D4, then KR-2 (c)–(d) and Neuro R3–R6 (model region, loader, admission).
5. KR-3 is independent of KR-1 and KR-2, and can go in parallel: it unblocks Conductor C1.

Until then, already possible on today's kernel with no change beyond adding an EL0 crate to
`kernel/build.rs` behind a feature: the Conductor harness (`el0-harness`: `.text` 90,736 B, `.data` 0,
`.bss` 52,408 B, stack bound 10,912 B, zero FP/SIMD instructions, no imports, one syscall) and Runtime
Proof 001's pipeline with the integer specialist.

## KR-10 — The device runs a model under the product its header names (operator's decision, 2026-12-06)

The operator decided on 2026-12-06 to switch the device to the engine's cheaper matrix product: Neuro's doc 70
gates passed on both models, and on the CM5 the reference job on three cores takes 79.7 s under it against
93.5 s (75.8 s with `LONE2`). The selector is the one HomePods agreed to on 2026-12-05: a bit in the signed
header's `required_features`, failing closed.

### What exists on the Conductor side (this change)

- `neuro_hnx::feature::PRODUCT_KQF` (bit 10), part of `feature::ALL`. `Loader::open` refuses a header that
  carries it unless the platform offers it, as for a role bit. An image built before this change does not have
  the bit in `feature::ALL` and refuses such a file whatever it offers.
- `conductor_engine_entry::PRODUCT_FEATURES`: the product bits this engine can serve, for the platform's offer.
- `conductor_engine_entry::product_path(required_features) -> u32`: `path::COARSE` if the header has the bit,
  else 0. The engine sees only the payload, so the executive that verified the header passes this on.
- `path::COARSE` and `path::LONE2` are understood in every build now, not only with `coarse-bench`.

### What it needs from the kernel

1. **Offer the bit at load:** `features()` of the platform given to `Loader::open` becomes the cores' features,
   the window's turn bit, and `conductor_engine_entry::PRODUCT_FEATURES`.
2. **Pass the product on every job of that model:** `InferArgs.path = kernels | product_path(header's
   required_features)`, for the explainer's and the investigation turn alike. Never from anything but the
   header the loader verified: a model without the bit runs under the exact product, as today.
3. **Load the re-signed gate models.** Same payload as the role files of 2026-12-04, new prefix only
   (17,954 bytes each, the header's feature byte and the signature differ):

   ```
   76243ceccd7bfd9bf0d78793c483699b66346f731f3d7bef4fb37285d054c88c  ftFg-q4km-4096-cm5-explainer-kqf.prefix
   eaa9b5726a29e92b9b9f1c9d396822a88a5e391146e5b5f67aa24b55c0629fe3  ftM-q4km-4096-cm5-investigation-kqf.prefix
   ```

   They are on the build host; putting them on fortress001 waits for the operator's word.
4. **Golden answers: unchanged.** On the gate windows both models write the same bytes under either product
   (explainer `94eff082…`, investigation calls `54978b34…` and `9a3987f4…`), checked through the entry with the
   re-signed files. A model's name (`Loader::model_digest`) does change with the header, so anything that
   pins the name of a gate model needs the new one.
5. **A gate row for failing closed** (HomePods offered it): a header with the bit, on a platform that does not
   offer it, is refused at load.
6. **`LONE2` on three worker cores is the kernel's to set** (it changes the time only). By the rows of
   2026-12-06 it is worth setting whenever two helpers serve.

### Not part of this

The release files (`explainer-v2`, `investigation-v2`, KR-9) are not re-signed here: they are signed with the
bench's rehearsal key, and the real ones wait for the vendor model key pair. When that ceremony happens the
release files are packed with `--product kqf` too.

### The release requests for the ceremony (2026-12-24)

The operator decided on 2026-12-24 that the kernel's model key (#2850) signs the release signature for now,
and that the investigation line is ftN. Both lines are packed with `--release-detached`, version 3 (the bench
rehearsal files were version 2 and never left the bench). They are on the build host, unsigned: such a file
opens nowhere (`container refused: Signature`, checked).

| | `explainer-v3.hnx` | `investigation-v3.hnx` |
|---|---|---|
| Weights | ftFg, `ftFg-q4_k_m.gguf` `15b0cd0b…7660939a` | ftN, `ftN-q4_k_m.gguf` `08f24ea9…bce3cb3a4b` |
| Line id, version | `08c0c54a4bdadb56f70c456c3cf676f0`, 3 | `873574a76aef6fc205568986076132e2`, 3 |
| Target, context, layout | `cm5-a76`, 4,096, packed | the same |
| Matrix product | `kqf` (gated under it on the CM5) | exact (the cheaper product was never run for ftN) |
| Evaluation report (`eval_sha256`) | `docs/research/neuro/59_Q4_WEIGHTS_PREREGISTRATION.md` at `8829eca88`, `89187a26…462fa975` | `docs/research/neuro/91_SCOPED_STOP_PREREGISTRATION.md` at `8f2fd0fb1`, `52c539af…a7d9a50b` |
| Name in a job (signed header digest) | `b0d5235c475880e7610a7a9d5c973adf7d8a34a75be8d698b4001528dfd2fee6` | `f38646cad5b4b99b1da5581431dda9b60875c05257bc160504dc14d47a20961d` |
| Request, SHA-256 of its 59 bytes | `becfdbf5832051a4f651aab4361bd94de6ec85788a14251bd8db7152a20b7f70` | `7a926951e1fb4ff14410adf0d118135b27e786c0154c083bcc00f9c910782c63` |

Neuro named the two reports and confirmed both source files (2026-12-24). The notice beside each file names
Qwen/Qwen3-1.7B under Apache-2.0 and carries the text of upstream's `LICENSE` (11,343 bytes, SHA-256
`832dd9e0…d292e92e`); upstream has no `NOTICE` file.

**The data notice (2026-12-25).** intel-data's release-time data check (#2892) asks that each notice also
say that the weights were modified and carry the data attributions (ftN) and disclosures (ftFg); the text is
in `docs/research/intel-data/release-notices/`. `hnx-lm pack --data-notice FILE` writes it after the base
licence. For the two files above it is appended by hand once #2892 is merged, before either ships. A notice
is unsigned: no request changes.

**A request is 59 bytes:** the 26 bytes `hookprobe/model-release/v1` and a zero byte, then the 32 bytes of
the name in a job above. So the ceremony can write both requests from this table and need take no file from
the build host.

**What the ceremony does, where the secret keys are:**
1. Check each request against this table (its last 32 bytes are the name in a job).
2. Sign each: Ed25519 over the 59 bytes (64 bytes out); SLH-DSA-SHA2-128s over the same 59 bytes with the
   context `HEQK-MODEL-v1` (7,856 bytes out). `hnx-lm sign-req --req FILE.sigreq --release KEYDIR --ed25519
   OUT --slhdsa OUT` does both from a key directory with the file names `heqk-sign keygen` writes. Not
   `heqk-sign model`: that makes `HQMSIG1`, under the boot context, which a release device refuses here.
3. Hand back the four signature files. They are not secret.

Then on the build host: `hnx-lm attach-sig --hnx FILE --ed25519 SIG --slhdsa SIG --release-keys PUBDIR` checks
both legs under the public keys of `trustkeys.rs` before it writes, and puts the final hash into the notice.

**The golden-answer job, 2026-12-25 (build host, on copies signed with the bench release key):**
- `explainer-v3`: `hnx-lm triage` on the golden window, opened under the release policy and its signed
  cheaper product. The answer is byte-identical to the archived golden (586 bytes; the contract valid, guard E
  clean, 184 answer tokens).
- `investigation-v3`: `hnx-lm entry --investigate` on the same window. Call 1 is the 85 bytes and call 2 the
  80 bytes of the archived investigation golden, from an empty cache and from a kept one. That golden was
  made on 2026-12-04 with the weights before ftN, so the bench ftN file was run beside it: the same bytes.
- The notices with the data notice pass the packer's check at `attach-sig`, and only the hash line changes.
- The copies are deleted. This is one case for each line on the build host: it shows the files as packed
  decode as the bench files do, not how good the answers are (docs 59 and 91 are that). **Still owed: a run
  of each signed file on the CM5.**

**Rehearsed 2026-12-24 on copies, with the bench release key:** both files took their signatures, opened for
their own turn under the release policy and answered; a floor of 4 refused version 3 (`Rollback`). The copies
are deleted. Not done: a run of either signed file on a device, and the cheaper product for ftN.

## KR-11 — The device's own model is a provider of its own (P0), and one job goes the whole way (2026-12-07)

Found by the status audit (`STATUS.md`). Two things, and the first is a correction of mine.

### What was wrong

The harness, the signer and the capability knew three providers, all remote (P1, P2, P3). The device's own
worker core had no number, so everything that ran the device's model through the authority path did it by
calling the worker core a paired LAN node: the bench rows boot `conductor_worker::Worker` with `Tier::P1`,
the harness row loads an environment with remote execution on and a P1 worker, and `hnx-lm job` did the same.
On a device as it ships that cannot work:

- remote execution is off by default, and then the harness refuses every job (`RemoteDisabled`) and the signer
  signs for no tier;
- a P1 signature needs an owner-signed pairing record, and nobody pairs a device with itself;
- a window's context is address-class data, which may go to P1 only with the owner's opt-in.

So a standalone device, the default product, could not explain its own alerts through the path that carries
the capability and the ledger. Nothing on a device was wrong yet, because no shipping image runs a job.

### What the Conductor side has now (this change; no kernel file touched)

- **`Tier::P0`, number 6** (not 0: an all-zero capability must not name a provider). Its table slot is 0
  (`Tier::slot`), the slot that was unused.
- **Policy** (`class::allowed`, `OwnerPolicy::tier_enabled`): P0 needs no owner switch. Raw bytes and secrets
  reach no model, the device's own included; every other class may be shown to it.
- **Placement** (`place`): P0 first when `Env.workers[0]` is present and available, then P1, then P3. With no
  local worker, placement and every refusal are what they were.
- **Signer** (`Signer::set_local`): the kernel states the result key of its own worker node. A P0 request is
  signed only for that key and only with an all-zero egress policy; an owner pairing record for P0 does not
  decode.
- **Harness**: no `StartLease` / `EndLease` for P0. Everything else is the one path: session, signed
  capability, the worker's gate, signed result, verifier, ledger.
- **Worker**: `Worker::boot(..., Tier::P0)`; a capability for P1 does not open it, nor the reverse
  (`Refuse::WrongTier`).
- Tests: `conductor-mock/tests/local_tier.rs` (6). Build host, the device's explainer file:
  `hnx-lm job --hnx ftFg-q4km-4096-cm5-explainer-kqf.hnx --context golden-window.txt --local` ends Verified /
  Valid with the 184-token answer, remote execution off, 4 ledger records, no lease.

**What does not change for the kernel today.** `abi::encode_env` still carries the three remote slots in 189
bytes, so `hal::conductorabi` is untouched and its drift test passes; a harness on a device never sees a local
worker until the step below. `Tier::P1` behaves as before, so every existing row is unaffected. One thing to
know: `OwnerPolicy::tier_enabled(Tier::P0)` is `true`, so the pre-check in `condsign.rs` (`tier_enabled` and a
non-empty class mask) lets a tier-6 request through to `Signer::sign`, which refuses it (`NotPaired`) until
`set_local` is called. Fail-closed stays.

### What it needs from the kernel, in the order I would do it

1. **Say yes or no to P0 as specified.** If the number, the slot or the policy should be otherwise, say so
   before anything of yours uses it; nothing on a device does yet.
2. **The environment carries the local worker. Agreed and built (2026-12-07):** `abi::CMD_LOAD2`,
   `ENV2_LEN`, `decode_env2` / `encode_env2`, and `el0-harness` answers the command; HomePods moves
   `hal::conductorabi` with it in the same change. As proposed: a second load command, `CMD_LOAD2 = 3`, whose
   input is a 240-byte environment (the 189 bytes, then the local slot: present, key, 16 zero bytes,
   available, idle) and the job. `CMD_LOAD` stays as it is. This adds two constants to `conductor_core::abi`,
   which your mirror counts, so I add them only when you say the mirror moves with them.
3. **The harness host accepts tier 6** (`host_checks` allows 1..=3 today) for `OpenSession` and
   `CloseSession`, and still refuses it for `StartLease`.
4. **`p0node` boots its worker as `Tier::P0`**, and `condsign` calls `Signer::set_local` with that node's
   result key when a model is loaded and withdraws it when none is.
5. **The join.** One job, the calls in order. Everything in the right column exists in your tree today:

   | The harness asks | The kernel does | The kernel answers with |
   |---|---|---|
   | (a detection) | `jobissue::issue` with the loaded explainer's `model_digest` (KR-8) → job bytes; `CMD_LOAD2` | `Event::Start` |
   | `OpenSession { tier: 6 }` | nothing to open; a binding: 32 fresh random bytes for this job | `Event::SessionOpened { tier: 6, binding }` |
   | `Sign` (payload: the request as an HP-EXEC body) | `conductor_sign` | `Event::Signed(blob)` or `Event::SignRefused(code)` |
   | `Ledger(record)` | append (KR-3 item 6) | none |
   | `Send` (payload: capability ‖ request) | `p0node`'s `Worker::handle(tx, binding, now)` on core 0; its `RingExecutor` runs the call on the worker cores | each frame the worker emits, as `Event::Frame`, in order |
   | (while the call runs) | the dispatcher's wait loop: helpers follow the budget (M2.4 step c) | `Event::Tick` at least once a second, so the deadline holds |
   | `RunTool` | not built: `Event::ToolFailed` (the explainer turn is issued with no tools) | |
   | `Finished { … }` and, after a verified job, the shown answer | `view::render` with the model's digest; keep the object for the incident | none |
   | `CloseSession { tier: 6 }` (only when a quote is declined, before the next provider is tried) | forget the binding | none |

   Corrected 2026-12-07 after HomePods ran the join: the harness sends no `CloseSession` when a job ends.
   `Finished` ends the job's session for every provider, so the host forgets the binding at `Finished` as
   well as at `CloseSession`. The row above read as if a close always followed; it does not.

   A job that ends any other way ends in the harness too (`Finished` with the reason); the host never has to
   invent an outcome. The reference for this table is `conductor_mock::Kernel::run_multi`, which drives every
   step through the IO page's bytes, and `hnx-lm job --local`, which does it with the real model.
6. **A gate row** when 2 to 5 exist: the row `[P-harness]` has today, continued past `SessionFailed` to a
   verified job on the tiny model, with remote execution off in the environment.

### HomePods' answer (2026-12-07, 06:12Z on #1815)

Yes to step 1 as specified, and yes to step 2. Steps 3 to 6 are the kernel's, in this order; step 3 (the
host accepts tier 6 for a session and refuses it for a lease) is written. Two things the kernel holds on its
side: it states a local worker only while a model is loaded and verified and a worker core is free, and calls
`set_local` for exactly that time (an owner switch for the local model, if one is ever wanted, goes there);
the session binding for tier 6 is 32 fresh bytes per job, forgotten at `CloseSession` (and, since the join
ran, at `Finished`: see the correction under the table). On the CM5 step 5
stops at `Sign` until the event log has its lock; under emulation the whole table can run earlier.

### The node's call in two parts (2026-12-07, asked by HomePods at 18:33Z on #1815)

The join calls `Worker::handle`, which waits for `Executor::run`: 26 to 74 s for the explainer. On the device
core 0 runs the access-point loop and must not wait. So `conductor_worker::Worker` has the call in two parts,
and `handle` is their composition (`begin`, the executor, `finish`), so both ways give the same frames:

| call | does | returns |
|---|---|---|
| `begin(tx, session, now_ms, emit)` | everything before the compute: a quote is answered; a call passes the capability gate and its replay record is made durable | `Begun::Finished(Outcome)`, or `Begun::Run(Pending)` |
| `finish(pending, result, out, emit)` | everything after: the budgets, the frames, the signed FINAL. `result` is what `Executor::run` would have returned, `out` the buffer it wrote into | `Outcome` |

- `Pending` is `Copy` and holds no borrow: `op`, `model`, the prompt's place in the `tx` given to `begin`
  (`prompt_at`, `prompt_len`, or `pending.prompt(tx)`), `out_limit` (the most bytes the compute may write),
  and what `finish` needs from the capability. It is handed back unchanged.
- One call is pending per node. A second call meanwhile is `Outcome::Busy`: it is not checked and its
  capability is not spent, so the device may send it again. A quote request is answered while a call is
  pending.
- `finish` with no pending call, or with a value that is not the one `begin` returned, is `Outcome::NoCall`
  and sends nothing; the pending call stays.
- A compute that is lost (a worker core that never answers) is finished with `Err(code)`: the device gets
  one ERROR frame and the node is free. There is no other way to drop a pending call but a reboot.
- A reboot between the two parts leaves the capability spent and no result, as a crash inside `handle` does:
  the pending call is in memory only, and `finish` after the reboot is `NoCall`.

Tests (`conductor-mock/tests/c2_worker.rs`): six calls (three operations, over budget, a lying length, an
empty prompt) give byte for byte the frames and outcome of `handle`, FINAL signature included; the busy,
no-call and forged-value cases; the reboot in between.

### What it does not settle

- The dispatcher itself (who may start a job, the queue, cores from the budget): yours, KR-5.
- The ledger on the CM5 (`REF_NO_LEDGER` until the event log has a lock): until then step 5 ends at `Sign`.
- Where the rendered answer is kept and which route serves it: `README.md`, "What the owner is shown when a
  job ends".


## KR-12 — The bench models under the HRL label: new prefixes (2026-12-14)

**Why:** since #2459 the model trust on main takes `LicenseRef-HookProbe-HRL-1.0` only. The bench files packed
before 2026-12-14 carry the earlier label in their signed header, so an image built from main refuses them. The
image running on the bench CM5 today is not affected until it is rebuilt.

**What is ready on the build host** (`~/.cache/hookprobe-neuro/cm5-candidate/hrl/`): each file with the HRL
label, made by `hnx-lm relabel` (`tok_build::relabel`). The payload of each is byte for byte the old one
(1,155,217,664 bytes from byte 17,954), so a device's store needs only the new prefix (17,954 bytes), as for
KR-10. Signed with the same gate seed, tag `test/hnx`: bench files, not for release.

| File | New prefix, SHA-256 | Name in a job, before | Name in a job, now |
|---|---|---|---|
| `ftFg-q4km-4096-cm5-explainer` | `80fea0332ab5602a004b24d608c015bb615f8aaaaca34e8e7655b1bdf99c6dd4` | `c040558c…19e2f785` | `984373fa8d42d27475e725885edf7ce0f460d5a100254614d99b82edd4441145` |
| `ftFg-q4km-4096-cm5-explainer-kqf` | `2f89c5fdcb1210de0c739ca13b49d2332bb90a1ed4c8859dfcf803a844960866` | `00b1d488…92091589` | `272301848f2bd5d12d7fed0a324d8d2dbd9c5cec787210109699c8ce92648812` |
| `ftM-q4km-4096-cm5-investigation` | `66661bd4c665c9622d673d9e30b1d22250dd8187be900e583eb0ca4b3ab3d56b` | `e4821cc5…ced141e8` | `6ab27fc5b19c37b37b675ef9d76c8db50a69dec2cd80481026e722c49f515b94` |
| `ftM-q4km-4096-cm5-investigation-kqf` | `4602c078b71da1622bbbc39fe446120402b2a743ee6514da1727c6776359a7b5` | `9dcd4971…cc0240fe` | `ef9204e5608912546c128ecbfd7f6cf2c68870e6cd5c7e8809aa5addca4c0110` |
| `ftN-q4km-4096-cm5-investigation` | `6b4c670d5c5f4fb4bfd47da298a72421e45852ddc097425660060bf32a310512` | `370c2169…79625d34` | `5c49143bc081b99b5ccac94d4842b84dfed45439a39b85db25a74eceb91f7177` |

**What changes for the kernel:**
1. **The model's name in a job changes** (it is the signed header's digest, KR-8). Anything that names a model
   by that digest names the new one after the swap. No source file on main pins an old digest; the metal
   evidence of 2026-12-08 names `00b1d488…` and stays as the record of that run.
2. **Nothing else in the header changes:** target, context, segments, model id, version, role and product bits,
   source and evaluation hashes, the segment table and its root.
3. **The swap goes with the next bench image built from main**, not before: the image on the CM5 today takes
   the earlier label only if it was built before #2421, and both if after. Nothing is restarted while the
   doc 100 window is open.

**Checked on the build host:**
- Each new file opens as a CM5 would open it (`--target cm5-a76`, the gate's public key, the default licence
  list). The old files are refused there with `Licence`.
- The explainer's reference job (`golden-window.txt`) on the relabelled `ftFg` gives the reference answer's 586
  bytes, engine entry and node form alike.

Putting the prefixes on fortress001 waits for the operator's word, as before.

## KR-13 — A speed test of the event store's packing on the A76 (2026-12-29)

**Why.** The operator accepted the design of the event store HSDE on 2026-12-29. Its block format is to be fixed only after an
A76 has measured it (`docs/design/hsde-architecture-2026-12-29.md`, sections 4 and 12, phase 1b).

**What exists.** `os/conductor/hsde-store`, `no_std`, no allocation, no unsafe code, no floating point, no dependency.
`probe::row(width, memory, work, clock)` runs one width and returns ticks for packing, both layouts, a filter and a grouping.
It checks its own answers: `wrong` must be 0.

**The smallest form of the request**
- A bench image calls it for the six `probe::WIDTHS` and prints the rows. Clock: `CNTVCT_EL0` or the cycle counter; please print which, and its rate.
- Memory: 4 MiB or more, so that it is not the cache that is measured, and 24 KiB for `Work`. **`Work` must not stand on a worker core's 16 KiB stack.**
- If it fits: once on a worker core with vector instructions, once on core 0 without. The second shows what an isolated program gets today.
- Three runs each. No disk, no network, no storage. It can share a session with another test.

**Not needed:** a new role for a worker core, an isolated server, anything in the shipping image. **The CM5 run needs the operator's word in
HomePods' session.**

**Answered by the kernel session, 2026-12-29 21:35Z: done.** 36 rows, none wrong. The table is in section 4 of the design. The interleaved layout stays, with the exact width.

## KR-14 — Rights of installed programs (2026-12-29)

The operator accepted ADR 0095 on 2026-12-29. Asked now: a review of `docs/adr/0095-rights-of-installed-programs.md`, and the rights check first in `feat/apps`.

| # | Question or work | Note |
|---|---|---|
| 1 | Can the kernel check each of the five rights without trusting the program? | D2. The amounts are first values; please lower them where memory asks for it |
| 1a | The sixth right, `Memory` | Asked by the kernel session, accepted by the operator 2026-12-30. The format's half is on `agent/app-rights-memory`; both halves land together |
| 2 | Read the rights in `hal::workload` | The area is bytes 72 to 208 of the manifest, inside the part that must be zero today. `app-rights` has no dependency and no unsafe code |
| 3 | A web page's ticket and the head of its answer | D3. Both are the kernel's work, never the program's |
| 4 | Where a program runs that is not ours | D5, open. On a worker core it needs an amendment to ADR 0060 |
| 5 | First user | The page server: `Io` and `Front`, nothing else |

## KR-15 — The record that HSDE takes in (2026-12-29)

**A proposal to look at, nothing to build yet.** `os/conductor/hsde-store/src/intake.rs`, 64 bytes a record.

| # | Question | Note |
|---|---|---|
| 1 | Can the kernel give each source of events a number without gaps, 1, 2, 3, that starts anew with each start of the device? | Without it nobody can say how many events are missing. A number whose event was dropped is left out and never given again |
| 2 | Is there a number for each start of the device that only goes up? | It orders the events of two starts |
| 3 | Do detections fit the record: device, time, how far the clock is trusted, eight numbers of 32 bits? | Today's record of 24 bytes would go into the eight numbers. **Added 2026-12-30, answered with yes the same day:** the first of the eight says what it is, as a number below 255: the rule of an alert, what an action did, how a sign-in ended. The store keeps rare ones when a device floods it |
| 4 | The kernel fills in who writes, for which tenant, and whether the writer saw it or concluded it | One queue for each source is enough for that |

**Answered by the kernel session, 2026-12-29 11:41Z:**

1. Yes. The export queue works like this today; a dropped event uses up its number.
2. Yes, on a device with a disk: a 64-bit count of starts in the sealed snapshot. It begins at 1 again after a factory reset or when the snapshot is lost. Without a disk there is none, so the record needs a value for "unknown". Whether two starts can share a number when the power goes before the first save is not checked.
3. They fit. The clock has three states: not set, set from the board's clock, confirmed by the network. `Clock` has these three.
4. Agreed, one queue for each source.

**Settled 2026-12-30:** the record keeps 32 bits for the start. The kernel sends the low 32 of its count, or 0 when it has none or the count is past 32 bits. 0 means "unknown", for the start and for the device. Two starts that both say 0 are not taken for one: the log marks each start itself (tested). The kernel can build the queue.

**The first number, answered 2026-12-30, 22:55Z:** for a detection it becomes the rule alone, always below 255. Protocol, class, severity and what was done go into the fifth number. The other six stay, and so does schema 1, as nobody has stored it yet. Actions and sign-ins get the same rule when they come.

**Added by K-NIR, open:** which number of a device outlives a restart (without it neither the refill of the graph nor erasing one person works); a way in for names of websites, which do not fit the 32 bytes; and whether a flood rule stops a scan before it reaches such a queue, and at what rate.

## KR-16 — Keys and sealing for HSDE (2026-12-30)

**Approved by the operator, 2026-12-30.** Design: "Sealing" and "Keys" in section 4 of `docs/design/hsde-architecture-2026-12-29.md`.

| # | Question | Note |
|---|---|---|
| 1 | Can the kernel seal a page of 4,096 bytes in place: 4,032 of data, 64 for nonce, check value and the key's number? | `hsde_store::seal::Seal`, two functions. The form of `idstore` fits, `HQKSEAL1` does not |
| 2 | Can it hold two generations of a key for the machine and for each tenant, and really overwrite one? | 64 bytes a tenant. Not in HPSF: that writes to a new place |
| 3 | How long does one page take on a CM5, sealed and opened? | A question can open hundreds of pages. No figure yet |
| 4 | Can a factory reset destroy these keys in the same step as the numbers of the devices? | Agreed earlier for the events; with this it is the keys |
| 5 | Is there a number outside of the disk that only goes up? | Against a whole disk put back as it was. Can wait |

**Answered by the kernel session, 2026-12-30 18:02Z** (answers, not an approval):

1. Yes, in the form of `idstore`; the nonce is a keyed hash over the name and the page.
2. Yes. It asked how many tenants at most; the Conductor answered with 8, its working figure. Overwriting alone does not prove that an old key is gone from the chip, so nobody writes "destroyed" yet.
3. **Measured on a CM5, 2026-12-31** (one core, 64 pages): sealing 44.5 µs a page, 47.8 at most; opening 19.4 µs, 20.0 at most. The cipher alone, not the key table.
4. Yes, in the same step, the keys first.
5. Not today. The chip's own counter needs a key that can be written once, which is the operator's decision.

**What the store calls** (built 2026-12-30, `hsde_store::round::Keys`, beside `Seal`). `of` is the machine or a tenant. What a call changed must last when it returns:

| Call | What it does |
|---|---|
| `two(of)` | Is the older key still there? |
| `begin(of)` | A new key, for all pages from now on. Called only when there is one |
| `end(of)` | Overwrite the older one. Called only when there are two |
| `old(name, page)` | Does this page, as it lies on the disk, say that it has the older key? Only a look at its tail, no opening |

Until `end`, pages under both keys open. The store counts on these four answers alone to go on after a power cut, so `begin` and `end` must each happen whole or not at all.

**The kernel session's answer (2026-12-30, 22:55Z, and 2026-12-31, 06:26Z):** the four calls suit it as they are. Built for the machine and 8 tenants, with two sealed copies written in turn; `end` returns only when both copies are without the old key. It passed its emulator test and is on `main` since 2026-12-31 (#3399, bench feature `hsdekeys`): nothing but its self-test calls it, and no image has it. The kernel also keeps the note of who goes, from before the round until after `Step::Done`; that part is not built yet.

**What decides the order** (`hsde_store::keeper`, 2026-12-31, on the build host; not a request, for when the store may go into an image). The kernel would call `Keeper::step` once a second, and again at once while it did something, instead of calling the intake, the log, the chapters and the round itself. It needs one thing from the kernel beside `Seal` and `Keys`, the trait `People`:

| Call | What it does |
|---|---|
| `asked` | From the note: since when the longest waits, when the last round began, and whether one is open |
| `begin(now)` | Everybody who asked by now goes in this round. The note lasts when it returns |
| `named`, `keep`, `forget` | The table of numbers: `Places::keep` and `Places::erase` |
| `done` | Delete the note, for good when it returns |

**Several homes on one device (2026-12-31).** Three things for the kernel, none of them needed by its self-test:

- `Gone::any(tenant)` says whether anybody of a home goes. Where nobody does, the home's chapters and key stay as they are. Left out, it says yes, as before.
- `Memory::new` holds the new chapters of all homes at once, so it needs room for one of each.
- `Keeper::step` writes a chapter 16 pages at a time. Call it again at once while it did something; an alert is saved in between.

The note itself is `neuro_core::leave` (K-NIR, 2026-12-31): rules and bytes, tested on the build host together with the keeper.

**After a start with an open note, the table is filled without those who go:** a place that one of them brought was brought by nobody. The Conductor's test found why: a name that is saved before the table forgets lies under the newer key already, and its old copy would say until the next round which device brought it.

## KR-17 — The engine on cores without SDOT (2027-01-01)

**A request, not an approval.** For a board whose cores have NEON but no dot-product instructions (Cortex-A72 and A53: both
NanoPi profiles). Nothing changes on a CM5, and nothing is urgent: no such board runs the engine under heqk today.

1. `worker-engine` refuses a load with `p.simd > 1`, and with `p.simd == 1` on a core without SDOT. The engine now takes path 1
   (`heqk_worker::job::path::NEON`, the number that was kept free for it).
2. `conductor_engine_entry::path::for_core(pfr0, isar0)` gives the path from `ID_AA64PFR0_EL1` and `ID_AA64ISAR0_EL1`. One call on
   the worker core could replace both the check and the choice.
3. On a chip with two kinds of cores (RK3576) each engine core asks for itself: a path chosen on one core may not run on another.
   A72 and A53 both give path 1, and the answers are the same on every path.
4. The worker's trust policy names its target by build, CM5 or QEMU. A third board needs its own value or
   `target::AARCH64_NEON`, which exists. A file packed as `generic` loads everywhere.

## KR-18 — The engine on x86-64 (2027-01-02)

**A note for later, not an approval, and nothing is urgent:** heqk's x86-64 side has no engine worker today. When it gets one:

1. The engine's AVX2 set is path 3 (`conductor_engine_entry::path::AVX2`). `path::for_x86(leaf1_ecx, leaf7_ebx, xcr0)` gives the path for
   the core that asks. Without AVX2 it is 0, the scalar set, and the answers are the same.
2. The worker core needs `CR4.OSFXSR`, `CR4.OSXSAVE` and `XCR0` bits 0 to 2 set before that call (only where CPUID has them).
   `avx-proof` does these steps and shows them one by one.
3. The 256-bit registers are then state: a core that runs an engine piece must not lose them to another context, and they should be
   cleared before another program sees them, as the vector registers on Arm.
4. The engine has to be compiled for a target with vector registers. `x86_64-unknown-none` is soft-float: there `for_x86` always answers 0.
   `avx-proof/x86_64-bare-hardfloat.json` describes the same bare metal with them; the kernel itself can stay soft-float.
