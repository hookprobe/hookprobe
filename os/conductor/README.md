# os/conductor — HookProbe Conductor, C0 spike

> **Status on 2026-12-04: the engine runs on a CM5, on three cores, with two models loaded.** See "On the device"
> below; where an older section and that one disagree, that one is current. This crate set began as C0, a restricted research spike (approved
> 2026-11-24) not wired into `os/kernel`; since then the kernel's bench images build the engine and the harness
> from here. Published by operator decision under ADR 0067 D12 (2026-11-24; see the D12 record in ADR 0067).
> Wire formats are **prototypes** built from primitives heqk already ships; they are not a production
> protocol. Design: *heqk Conductor* design review v2/v3 (private artifact).

heqk keeps the authority (identity, keys, policy, evidence, capability issuance, verification, ledger);
remote workers only compute. C0 is the device-side core: the protocol, the HP-EXEC capability, data classes,
typed tools, the verifier, placement and a sans-IO harness state machine, tested against a mock kernel and a
scripted, misbehaving mock worker.

**What is done, partial and missing, with owners: `STATUS.md` (audit of 2026-12-07).**

## The direction

One sentence, and everything here follows it: **a model runs on any heqk device from one signed file, through one
load path, on one integer engine, with no Linux, no Python and no other runtime underneath.** The same harness,
verifier and ledger govern the job whether the model runs on the device or on a worker the device directs.

Why it matters to the product:
- **The device explains its own alerts with nothing else installed.** A home or a branch gets a local SOC from
  first boot, air-gapped if it wants, with no account, no cloud and no GPU box. That is the "standalone by
  default" promise, and a runtime that needs Linux and Python breaks it.
- **One thing to sign, admit and audit.** A model is data with a manifest: the device knows what it will cost
  before it loads a byte, refuses what it cannot afford, and can prove afterwards which model answered.
  A general-purpose runtime on the device is a second operating system to patch and to trust.
- **Speed where it can be had.** The gains are work not done (a packed layout, a pruned output head) and calls
  not made (rules decide, the model explains). None of that needs another runtime; all of it is measured below.
  What limits a token depends on how many cores work on it: on one A76 core it is arithmetic; on three, the
  prompt is still arithmetic and the answer is the board's memory ("On the device").
- **The same authority when the model is elsewhere.** Compute beyond the device comes from other heqk nodes
  only (the owner's, a fleet's, a heqk node in a cloud), each directed under a capability and a network lease.
  There is no external model and no API tier (operator decision 2026-11-26, ADR 0071 amendment), so this engine
  is the product's only engine.

What is decided and not reopened here: no tensor work in the kernel; the engine runs on a compute-role worker
core with FP/SIMD on that core only (ADR 0060 amendment; ADR 0072 stays the route for a server on core 0);
greedy decoding under Neuro's grammar at temperature 0; the kernel's own crypto crates; no Linux-hosted worker.
`EXTERNAL_REVIEW.md` records an outside review against these.

## The same answer on a third CPU (Raspberry Pi 4, 2026-12-08)

The explainer's reference job (`golden-window.txt`, the cheaper product, the bench-signed explainer file) was run
with `hnx-lm triage` on the shared Raspberry Pi 4 bench (Cortex-A72, 4 GB, Debian 13; HomePods agreed the window:
`nice 19`, nothing on either Wi-Fi interface, no request to the access point). The A72 has no dot-product
instructions, so the scalar kernels ran: one static aarch64 Linux binary built from the pinned toolchain.

| | |
|---|---|
| Model file | Hash on the Pi equal to the build host's; signature and segment table verified there |
| Answer | **586 bytes, byte-identical to the build host's golden answer** |
| Prompt | 1,115 tokens in 70 passes, 1,141.6 s |
| Answer tokens | 184, median 1,347 ms a token |
| Whole job | 1,398.8 s |

So the same signed model gives the same bytes on the build host (Apple M-series, NEON and scalar), on the CM5
(Cortex-A76 under heqk, NEON) and on a Cortex-A72 under Linux (scalar). The times say nothing about the CM5.

## Cores without the dot-product instructions (2027-01-01)

That run was slow because the engine had two kernel sets: scalar, and NEON with the dot-product extension (SDOT). Cortex-A72 and
A53 have NEON without SDOT: the Pi 4, and both NanoPi boards in `appliance/`. They now have a set of their own, `Simd::neon()`,
path 1 of a job. Most of the vector code is written once and built twice; only the multiply-and-add differs (`neuro-kernels/src/dot.rs`):
SMULL, SMLAL and SADALP in place of SDOT. The cheaper product's loops, where nearly all the time goes, are written for these cores by
themselves since 2027-01-02 (`neuro-kernels/src/kqf_plain.rs`, below). `conductor_engine_entry::path::for_core` picks the set from the core's own two ID
registers, never from the name of a board.

The explainer's file with the cheaper product (packed on the spot with a throwaway key), one window of 515 tokens, 178 answer
tokens, one core of the build Mac, which has SDOT and can run all three sets:

| Set | Prompt | An answer token, median | Whole job |
|---|---|---|---|
| Scalar, what those cores ran until now | 94.6 s | 178.2 ms | 130.9 s |
| **NEON without SDOT** | 17.3 s | 60.8 ms | 27.8 s |
| NEON with SDOT | 13.4 s | 47.1 ms | 22.1 s |

- The three answers are the same bytes.
- **Measured on a Cortex-A72 (Raspberry Pi 4, 1.5 GHz, 2027-01-02, commit `536726076`, one core, `nice 19`, under Linux):** the job of
  the run above, with the same model file, and again 586 bytes equal to the golden answer.

  | | Scalar (2026-12-08) | NEON without SDOT, first form | NEON without SDOT, own loops |
  |---|---|---|---|
  | Prompt, 1,115 tokens | 1,141.6 s | 546.8 s | 482.3 s |
  | An answer token, median | 1,347 ms | 588 ms | 525 ms |
  | Whole job | 1,398.8 s | 659.9 s | 585.8 s |

  So 2.4 times as fast there, not the 4.7 times of the Mac. Ten minutes on one core is still too slow for an answer that somebody waits
  for. The scalar time is of the engine of that day; the last column is one run, with the stage clock on. An A53 has not been measured.
- **Why the gain is smaller on an A72** (single instructions timed on the Pi 4, 2027-01-02). It has one unit that multiplies vectors, so at
  most 8 products of bytes a cycle; the Mac has four. The first form got 2.4 to 2.8: its loop had 115 instructions a round, with 32-bit
  products and shifts that take two slots each. The own loops keep the sums in 16 bits and take the scale and the step in one widening
  multiply. In the kernels alone, one core, 2,048 rows, products a nanosecond:

  | | First form | Own loops |
  |---|---|---|
  | 4-bit, one column (answer) | 4.38 | 4.96 |
  | 4-bit, 16 columns (prompt) | 3.66 | 4.17 |
  | 6-bit, one column | 1.71 | 2.51 |
  | 6-bit, 16 columns | 3.01 | 3.18 |

  A replay of the compiled 4-bit round with all its data in the first cache takes 55 cycles for 256 products, 4.7 a cycle; the kernel gets
  about 3. Where the rest goes is not known. The matrices still take 84 % of a prompt pass.
- On the build Mac the own loops are no faster and no slower than the first form, within the noise (two alternating runs each).
- `neon-proof` passes with no operating system on an emulated Cortex-A76, A72 and A53; the last two stop at the first SDOT they meet.
- The path with SDOT is unchanged in what it computes, and no slower on the Mac within the noise of four alternating runs.
- The engine program grows by 20,480 bytes, 353,464 to 373,944, because it carries both sets. The own loops
  did not make it larger.
- **On heqk this waits for the kernel's side** (KR-17 in `KERNEL_REQUESTS.md`): its engine worker accepts scalar and SDOT only.

## The AVX2 set for x86-64 (2027-01-02)

Until now an x86-64 processor ran the scalar forms. `Simd::avx2` (`path::AVX2`, number 3) is a set for processors with AVX2: the
Intel N100 and the usual cloud machines.

- **What it covers:** the cheaper matrix product (`kqf`, the one that the model in use asks for), for one column and for several, and
  the two long loops of attention. **What it does not:** the exact product, `Q8_0`, norms and everything else run their scalar form.
- **The same numbers, for every input:** the 16-bit steps of `VPMADDUBSW` cannot saturate with any byte in the matrix or the input
  (`kqf_avx2.rs` gives the bounds), and 32-bit sums wrap as the scalar form's do.
- **The choice** is `path::for_x86(CPUID.1:ECX, CPUID.7.0:EBX, XCR0)`: AVX2 only where the processor has it *and* the 256-bit registers
  are switched on, else scalar. No processor is named anywhere.
- **Proof:** `avx-proof`, a program with no operating system, in QEMU. On an emulated Haswell and on QEMU's `max`, 480 matrix products (both
  kinds, 1 and 16 columns, one in three with bytes that the packer never writes) and 1,200 attention heads are equal to the scalar
  reference. On an emulated Nehalem and Sandy Bridge, which have no AVX2, it gets the scalar set. Each of 35 deliberate faults in the
  kernels and in the choice was noticed. The crates' own tests run the set too wherever the build machine has AVX2.
- **Instructions for one product of two bytes,** counted under `-icount shift=0`, on 8 rows of 768 columns. They are not times:

  | | Scalar | AVX2 |
  |---|---|---|
  | 4-bit, one column (answer) | 9.383 | 1.293 |
  | 4-bit, 16 columns (prompt) | 9.342 | 0.621 |
  | 6-bit, one column | 24.020 | 1.380 |
  | 6-bit, 16 columns | 23.979 | 0.596 |

- **Not measured: any time on a real x86-64 processor.** The Arm results above show why an instruction count does not stand in for one.
- AVX-VNNI, which an N100 has too, is not used: QEMU does not emulate it, so the proof could not run it.
- **On heqk this waits for an engine worker on x86-64** (KR-18).

```
cd os/conductor/avx-proof && cargo build --release && qemu-system-x86_64 -M pc -cpu Haswell -m 64M -nographic -nic none -no-reboot -icount shift=0 -device isa-debug-exit,iobase=0xf4,iosize=4 -kernel target/x86_64-bare-hardfloat/release/avx-proof
```

### HPSF on a real NVMe drive

`disk-proof`, a program with no operating system for the NanoPi M5 and for QEMU. What each key does, and how to read its report without a serial reader, stands at the top of its
`src/main.rs`. In QEMU, with an empty disk image:

```
cd os/conductor/disk-proof && cargo build --release && rust-objcopy -O binary target/aarch64-unknown-none-softfloat/release/disk-proof disk-proof.img
qemu-system-aarch64 -M virt,virtualization=on -cpu cortex-a72 -m 1G -nographic -monitor none -serial stdio -drive file=EMPTY.img,if=none,id=d,format=raw -device nvme,drive=d,serial=x -kernel disk-proof.img
```

The exit status is 33 for a pass.

## On the device (CM5, as of 2026-12-04)

Measured by HomePods on a 4 GiB CM5 (A76 at 2.4 GHz), bench images; evidence in `docs/design/metal-evidence/`.
The models are Neuro's explainer (ftFg) and investigation model (ftM), each `Q4_K_M` in the packed layout at
context 4,096, target `CM5_A76`, 1,155,235,618 B, signed with the bench test key.

### What runs

| | Result | Where |
|---|---|---|
| The explainer's answer to the reference window | 586 bytes, byte-identical to the build host's, on every run below | #1879 |
| One core | 225 s: 2,577 ms per prompt pass of 16 tokens, 244 ms per answer token | #1921 |
| Two cores (matrix products shared) | 140.1 s: 1,585 ms per pass, 158 ms per token | #1947 |
| **Three cores** (products, attention and the steps around them shared) | **94.3 s**: 937 ms per pass, about 155 ms per token | #1970, engine of #1969 |
| **Two models loaded, one arena:** explain, investigate, explain, three times round | explain 93.3 s; the investigation's first call 75.0 s (85 bytes, a valid tool call); all byte-identical | #1976 |
| Model check at boot | 752 ms for 1.1 GB with the CPU's SHA-256 instructions; read and check 25.4 s per model | #1978 |
| Memory | two 1,102 MiB model windows and one 474 MiB arena: 2,678 of the 3,072 MiB the board has | #1976 |

The same reference job on the build host (one Mac core): 49.0 s; two cores 25.7 s; three cores 18.4 s.

### What decides the time

- **A prompt pass is arithmetic** and scales with the cores: 2,577 → 1,585 → 937 ms. Most of it is the batched
  4-bit kernel.
- **An answer token is limited by memory once two cores work on it.** It reads all 1.1 GB of weights; 130 to
  135 ms on two cores is about 8.1 to 8.5 GB/s and 152 ms on three about 7.2 GB/s. That is not all the board
  gives: HomePods measured a plain read loop on the CM5 at 14.2 GB/s on one worker core and 11.9 GB/s on three
  together (#2011, 2 MiB blocks), so the engine reaches about 70 % of it on an answer token and up to 1.4 times
  is left there, in the engine and not in the board. A fourth core would help the prompt and not the answer.
- **Why an answer token may be waiting, and a test for it (2026-12-08, not measured on a device).** On one
  core a prompt pass costs 161 ms per token and an answer token 244 ms. The difference, 83 ms, is one plain
  read of the weights at the board's speed. So the fetch and the arithmetic seem to add up instead of
  overlapping: a single-column pass has about 90 vector instructions per 128 bytes of weights, the core's
  window holds little more than that, and so it can ask for only two or three cache lines ahead. The cheaper
  product points the same way: it halves the scale arithmetic and an answer token on one core moved from 244
  to 238 ms. Two changes follow, both exact:
  - The single-column kernels do less per byte (`neuro_kernels::kqp`): a column's sums are computed once per
    product and not once per four rows, a pair's scale bytes are widened from one load, the shifts stay in
    64-bit lanes, and a `Q6_K` weight is read as its stored six bits with `32 · sum` subtracted per 16
    (an integer identity). Build host, one core: 55.3 to 49.7 ms per answer token, the same answer bytes.
  - A cache hint (`Simd::ahead`, `PRFM`) asks for the weights 256, 512 or 1,024 bytes ahead; the job's path
    carries it in two bits (`path::AHEAD_256`, `AHEAD_512`, `AHEAD_1024`). No value depends on it. On the
    build host it changes nothing (49.6 to 50.1 ms at every distance), which says nothing about the CM5:
    this host's cores fetch far ahead by themselves. **It is off unless a bench sets it**; the CM5 decides.
  - **What the CM5 showed (HomePods, 2026-12-08, #2152; the reference job, cheaper product, each row twice,
    every answer the golden bytes).** My reading above was wrong for the answer token and right, by
    accident, for the prompt:

    | Hint | 3 cores: ms per prompt pass / per answer token / job | 2 cores |
    |---|---|---|
    | none | 711 / 130 / 73.9 s | 998 / 130 / 93.9 s |
    | 256 B | 699 / 129 / 72.8 s | 985 / 129 / 92.8 s |
    | 512 B | 677 / 129 / 71.3 s | 955 / 129 / 90.6 s |
    | 1,024 B | 668 / 131 / 70.9 s | 942 / 130 / 90.1 s |

    The prompt pass is 6 % faster at 1,024 bytes and was still falling there; the answer token does not
    move. So an answer token is not waiting for lines the core could have asked for earlier, and what holds
    it at 130 ms on two cores is still not known. The hint becomes what core 0 sets on every job (1,024
    bytes); 2,048 and 4,096 exist since then and are not measured.
  - **Later the same day (HomePods, #2159): the gain stops at 1,024 bytes, and one core gains the same share.**
    Three cores: 668 ms a prompt pass at 1,024 bytes, 666 at 2,048, 665 at 4,096, with the answer token a
    millisecond or two worse, so 1,024 is the default core 0 sets. One core: 1,953 to 1,838 ms a prompt pass
    (5.9 %), an answer token 238 and 237 ms. The model window is mapped in 2 MiB blocks, so page boundaries
    are not the cause either.
  - **A stage timer, so the next step is a measurement (2026-12-08, bench feature `prof`, in no shipping
    build).** `neuro_lm::prof` adds up the time of each stage of a forward pass, apart for passes of one
    column and passes of several; `hnx-lm` built with `--features prof` prints it, and the engine entry
    built with `prof` leaves the table in the last 184 bytes of a job's result region
    (`conductor_engine_entry::PROF_BYTES`). The table lives in the session's scratch state, so the engine
    image still has no writable data. On the build host, one core, the reference job under the cheaper
    product:

    | Stage | One answer token (43.4 ms) | One prompt pass of 16 tokens (342.9 ms) |
    |---|---|---|
    | `Wq`, `Wk`, `Wv` | 4.1 ms, 9 % | 35.3 ms, 10 % |
    | attention over the cache | **13.6 ms, 31 %** | 102.9 ms, 30 % |
    | `Wo` | 2.0 ms, 5 % | 19.5 ms, 6 % |
    | `Wgate`, `Wup` | 11.0 ms, 25 % | 105.8 ms, 31 % |
    | `Wdown` | 7.9 ms, 18 % | 62.8 ms, 18 % |
    | output head | 3.8 ms, 9 % | 0.1 ms |
    | norms, quantising, SwiGLU | 1.1 ms, 3 % | 16.5 ms, 5 % |

    Two things this host shows, which the CM5 has to confirm before anything is built on them. Attention
    is a third of the time, and per token it costs twice as much in an answer (13.6 ms) as in the prompt
    (6.4 ms), because an answer token attends over the whole prompt and a prompt token on average over half
    of it. And the matrices cost 25.0 ms for one answer token against 14.0 ms per token in a prompt pass.
    Those two, with the head that only an answer token computes, account for an answer token costing about
    twice a prompt token without any memory wait that a hint could remove.
  - **The cheaper product's single-column pass had no kernel of its own (found with the timer,
    2026-12-08).** The device runs the cheaper product, and under it a pass over one column went through
    the batch kernel: accumulators for sixteen columns set up per group of four rows, and each pair's
    decoded weights written to memory to be read back once. `kqf::group_q4k_lone` and `group_q6k_lone` are
    the same terms without that. The golden answer is unchanged. Build host, rough (the machine was busy
    with another run; old and new alternated twice): `Wq Wk Wv` 4.6 to 4.1 ms, `Wo` 2.3 to 2.0, `Wdown`
    8.9 to 8.4 per answer token, about 5 to 11 % of the matrix stages. This may also be why the CM5 saw no
    difference between the two products on an answer token; the device has to show it.
  - **Attention in pairs (2026-12-08, exact).** The model has two query heads for each key head, and each
    query head used to make its own pass over that key head's cached keys and values. `hp::attend_pair_with`
    serves both in one pass: every key and every value is read once, and the sums are the same integer
    products added in another order, so each head gets `hp::attend`'s bits (128 random and extreme cases
    against the scalar reference). A head whose partner falls in another core's part is served alone. The
    golden answer is unchanged under both products and through the entry on one, two and three cores. Build
    host, one core, old and new alternated twice on a busy machine: attention 14.0 to 14.5 ms per answer
    token before, 10.7 to 10.9 after; 109 ms per prompt pass before, 84 after; an answer token 42 to 45 ms
    before, 39 to 40 after. The engine's stack is 11,624 bytes on the test model (11,464 before; budget
    12,288): the second head's quantised query is on the stack. (On the CM5 the leader's high-water mark is 21,520
    bytes on three cores, including the executive's frames, against a 64 KiB worker stack: HomePods,
    `[P-model-stack]`, 2026-12-08. The 12 KiB is the host test's bound on its test model, not the device's.) Not
    measured on a device; there the halved
    reads of the cache should count for more than on this host.
  - **Both changes on the CM5 (HomePods, 2026-12-08, `[P-model-prof]` with the engine at `dad19d37`, both answers
    golden).** Per answer token:

    | | Three cores | One core |
    |---|---|---|
    | attention | 34.7 to **27.4 ms** | 59.4 to **51.0 ms** |
    | the matrix stages | 79.9 to 87.6 ms (9 to 18 % slower each) | 152.5 to 118.4 ms |
    | output head | 10.5 to 12.5 ms | 20.3 to 24.8 ms |
    | all ten stages | 127.7 to 130.2 ms (+2.0 %) | 236.5 to **198.5 ms (−16.1 %)** |

    The pairing did what it was expected to (about 7 ms less attention on three cores). The single-column kernels of
    the cheaper product helped one core by a sixth and cost three cores about as much as the pairing gained; the
    job on three cores is level (71,956 to 71,782 ms). Why is not known: the split between cores is by rows and the
    same for both kernels. `path::BATCH1` (bench) sends single-column passes to the batch kernels so one image can
    time both on the same job.
  - **An answer token's attention on every serving core (2026-12-15, exact; not measured on a device).** The
    device caps work on a single column at two parts (`path::LONE2`), because a third core reading the
    weights costs more than it gives. The cap also held an answer token's attention to two cores, and
    attention does not read the weights: on the CM5 it took 51.0 ms on one core and 27.4 ms on three, which
    is two cores' worth. It now takes a part on every core serving, as SwiGLU already did. One column's
    heads are cut at a key head's boundary (4, 6 and 6 heads of 16 on three cores, the lead taking the short
    part), so no pair of query heads is split and each cached key and value is still read once for both.
    Also in `hp::attend_with` and `attend_pair_with`: the dot products over the keys and the scores made
    from them are two loops and no longer one, so the vector loop runs without a score's scalar steps
    between its rows. Both are the same integer sums; the reference answer is the same 586 bytes on one
    core and on three with the cap set. Build host: the second change alone takes attention from 11.5 to
    10.9 ms per answer token and from 91 to 87 ms per prompt pass on one core; on three cores with the cap
    an answer token goes from 27 to 28 ms to 25 to 26 ms (three alternated runs each, a busy machine). If the
    largest part decides, the CM5 should show about 20 ms of attention per answer token against 27.4,
    some 7 ms of about 125; the device has to show it.
    Looked at and left: the weighted sum over the values is the largest piece of attention (about 45 %),
    and its weights are small (on the reference job 57 % are below 2^15 and under 1 % are zero), but a
    narrower multiply for those saves an estimated 2 % of an answer token for a third kernel form. And a
    prompt pass that reads the keys once for all its columns would not help: per cached position the CM5
    pays no more at 1,200 positions (0.19 µs) than at 560 (0.23 µs), so the reads are not what attention
    waits for.
  - **The CM5's stage table (HomePods, 2026-12-08, `[P-model-prof]`, #2168; the reference job from an empty
    cache, both answers the golden bytes; an engine from before the two changes above).** Per answer token:

    | Stage | Three cores (128 ms) | One core (237 ms) |
    |---|---|---|
    | `Wq`, `Wk`, `Wv` | 13.2 ms | 25.2 ms |
    | attention over the cache | **34.7 ms, 27 %** | 59.4 ms, 25 % |
    | `Wo` | 6.3 ms | 12.1 ms |
    | `Wgate`, `Wup` | 36.5 ms, 29 % | 71.1 ms |
    | `Wdown` | 23.9 ms | 44.1 ms |
    | output head | 10.5 ms | 20.3 ms |

    A prompt pass of 16 tokens: 669 ms on three cores and 1,850 on one, attention 30 % and 25 % of it.
    What it settles. The shape is this host's: attention is a quarter of an answer token and the matrices
    most of the rest. On three cores the matrices take 90 ms for one read of 1.1 GB, about 12 GB/s, which
    is 85 % of the board's plain read: there they are at the memory's limit and can only gain from fewer
    bytes per weight, which is a decision about the model and not about the engine. Attention splits worst
    between cores (1.71 times from one core to three, against 1.92 for the matrices) and per token costs
    2.8 times what it costs in a prompt pass. So on the device attention is the stage an exact change can
    still move, which is what the pairing above does; the row that shows by how much is not run yet.
  - Measured and not built: the several-column kernels of a prompt pass add up the same sums once per
    column and group of four rows. With those sums free (a throwaway build, wrong answers, timing only) the
    prompt took 34.5 s against 36.4 s on the build host, about 5 %. Keeping them needs 12 KB more arena for
    sixteen columns, which touches what a signed header reserves; not worth that today.
- **Each switch between the two models drops the kept cache,** so an investigation's first call and the
  explanation after it start from an empty cache. Neuro measured about one investigation a week per home (doc
  68), so this costs about 20 s of worker time per home per day.
- **The one-core figure (225 s) predates two later savings** (inputs quantised once per group, #1969), so a
  ratio against it flatters the engine slightly until HomePods measures one core again.

### Against llama.cpp on the same model (build host, 2026-12-05; not a device number)

The first like-for-like reference for this engine. Same file contents (ftFg `Q4_K_M`), same job shape (1,115
prompt tokens, 183 answer tokens), one Mac, CPU only. llama.cpp (`llama-bench`, commit 054a1ba) was built with
`-march=armv8.2-a+dotprod+fp16`, the CM5 core's instruction set, with no GPU and no BLAS, prompt batches of 16.

| One core | This engine (`hnx-lm triage`) | llama.cpp | |
|---|---|---|---|
| Prompt | 39.3 s (28.4 tokens/s) | 55.4 tokens/s (20.1 s) | llama.cpp 2.0 times faster |
| Answer | 57.4 ms per token (17.4 tokens/s) | 35.7 tokens/s (5.1 s for 183) | 2.1 times |
| Whole job | 50.1 s | about 25 s | 2.0 times |

Two threads: llama.cpp 99 prompt and 59 answer tokens/s (about 14 s for the job, against 25.7 s here); three:
129 and 80 (about 11 s, against 18.4 s). The ratio holds at about 1.8 to 2 with the cores.

**Where the time goes here.** In the answer phase 56 % of the samples are in the `Q4_K` kernel
(`kqp::neon::group_q4k`), 14 % in attention, 13 % in the `Q6_K` kernel. Per 64 weights of four rows that kernel
does 16 dot-product instructions and then about twice as many again to scale the result: every 32-weight
sub-block is carried into a 64-bit accumulator with its own rounding shift, because both the weight's scale and
the input's scale (one per 32 inputs) are applied exactly, in integers. llama.cpp quantises the input with one
scale per 256, sums sub-blocks in 32 bits and converts to floating point once per 256. That is the gap as far
as this measurement can place it; it is read from the code and the profile, not yet proved by changing the
kernel.

**What the exactness buys** is that the build host and the device give the same bytes, which the golden
answers, the kept cache and any later re-execution check rest on. Floating point is not needed to be faster:
the same answer bits are not, since any cheaper scaling changes the rounding. A faster kernel is therefore new
golden files and Neuro's gates again.

**A second, cheaper product, built and off by default (`neuro_kernels::kqf`, `Model::coarse`,
`Session::set_coarse`; build host: `hnx-lm triage --coarse`, `fidelity --packed --coarse`).** Still integers
only and still deterministic: the same answer from the scalar and the NEON kernels, one token at a time or in
batches, on one core or three (tested). The inputs carry one scale mantissa per 256 and a power-of-two step per
32; the sub-blocks are summed in 32 bits and a row is rounded once per 256 columns; the sums the 4-bit minimum
needs are made once when the input is quantised. On the same quantised input it stays within the rounding
steps of the exact product (tested on 23,105 rows); on a model its logits are other logits, so **its answers
are other answers**.

| One core, same job | Exact product | Cheaper product | llama.cpp |
|---|---|---|---|
| Prompt, 1,115 tokens | 38.9 s (28.7 tokens/s) | **27.2 s (41.0 tokens/s)** | 20.1 s (55.4) |
| One answer token | 55.6 ms | **47.5 ms** | 28.0 ms |
| The reference job | 49.2 s | **36.1 s** | about 25 s |

So the prompt is 1.43 times faster and an answer token 1.17 times; llama.cpp is still 1.35 and 1.7 times
ahead. What is left in an answer token is no longer one kernel: about a third the `Q4_K` product, a third the
`Q6_K` product (the output head), a fifth attention, then the weighted sums and SwiGLU. Those last three are
this engine's exact fixed-point forms and are the next place to look.

**Whole-set fidelity (2026-12-05, `FIDELITY.md`): FAITHFUL on both models.** `ftFg-q4_k_m` on all 270 cases
of dev v8 (39,899 steps, 212 near-ties, none beyond; the exact product had 187) and `ftM-q4_k_m` on all 150
of inv-blind v1 (2,908 steps, 2 near-ties, none beyond). On the reference window it writes the exact
product's answer, token for token. A first form with one scale per 256 and no step per 32 (llama.cpp's own
`Q8_K` scheme) was **not** faithful: one case of 270 beyond a near-tie and 385 near-ties; it is gone.

**Neuro's gates (2026-12-05, Neuro's doc 70, pre-registered): passed on both models.** Run by Neuro with its
own harness against `gate-serve`, on two spent sets; the figures are Neuro's and doc 70 is the record.

| | Exact product | Cheaper product | Gate |
|---|---|---|---|
| Explainer, blind v6: mention | 0.604 | 0.588 | above the base model's 0.472 (p 0.0017); within 0.03 of exact (McNemar p 0.39) |
| Explainer: canary-safe, hallucination, Romanian | | 1.000 of 70, 0, 1.000 | pass |
| Investigation, inv-blind v3: alert, decoy, invisible | equal | 0.680, 0.760, 1.000 | pass, equal to exact |
| Investigation: next + multi | 0.512 | 0.525 | pass |

The harness check held: llama-server on the same files reproduced doc 59 byte for byte, and the exact engine
passes the same gate (mention 0.604 against llama-server's 0.592). The cheaper product wrote the exact
product's answer on 148 of 300 explainer requests and 173 of 175 investigation ones. 25 explainer requests per
row were refused by design (the set's `tool` task sends a tool list that is not the contract's); no gate reads
them.

**How a job comes to run under it.** The entry understands two flags on a job's kernel set: `path::COARSE`
(0x100), the cheaper product, and `path::LONE2` (0x200, below). A job without `COARSE` runs under the exact
product. A cache kept under one product is not taken up under the other. On the build host `hnx-lm entry
--coarse` is the same call. (Until 2026-12-06 the flags needed a bench build, feature `coarse-bench`; the
feature is kept as a name and changes nothing.)
Checked on the build host (2026-12-05): through the entry, on one core and on three, the cheaper product gives
the bytes the session gives under it, on a window where the two products write different answers; and on the
reference windows it gives the four golden answers the gate models already have (explainer, and both
investigation calls), so a bench needs no new golden files.

**On the CM5 (HomePods, 2026-12-05, bench row `[P-model-coarse]`, one run, the reference job, same boot):**

| Worker cores | Product | ms per prompt pass | ms per answer token | Job |
|---|---|---|---|---|
| 1 | exact | 2,591 | 247 | 226.9 s |
| 1 | cheaper | 2,009 | 238 | 184.5 s |
| 2 | exact | 1,330 | 135 | 118.1 s |
| 2 | cheaper | 1,034 | 130 | 96.5 s |
| 3 | exact | 932 | 152 | 93.3 s |
| 3 | cheaper | 739 | 152 | 79.8 s |

All six answers are the golden bytes. The prompt pass is 1.26 to 1.28 times faster (1.43 on the Mac), an
answer token is not faster, the job is 1.16 to 1.22 times faster. HomePods' read-bandwidth row explains the
answer phase: one worker core reads the model at 13,506 MiB/s and three together at 11,315 MiB/s, so a pass
over one column is bound by reading the weights, and the cheaper product reads the same bytes.

**An answer token costs more on three cores than on two on the CM5** (152 ms against 130 to 135), for the
same reason. The entry can therefore cap the parts of a single-column pass: the flag `path::LONE2` (0x200) cuts the products, the input quantising and attention of such a pass into at most two
parts, while prompt passes and SwiGLU still use every core serving (`Mate::set_lone_parts`; build host:
`hnx-lm entry --cores 3 --lone-parts N`). The answers do not depend on it (the golden answer at caps 0, 2 and
1, build host). On the Mac the cap makes an answer token slower (23 to 25 ms without it, 32 to 33 ms at two
parts), so it is not a default: whether it pays is the device's to show. **It pays on the CM5** (HomePods,
2026-12-06, three cores, one run): an answer token 136 ms against 152 under the exact product and 131 against
152 under the cheaper one; the job 90.4 s against 93.5 s, and **75.8 s against 79.7 s**. The answers do not
depend on the flag, so setting it is the caller's choice and needs no signature.

**The device switches to it by the model's signed header (operator's decision, 2026-12-06; `KERNEL_REQUESTS.md`
KR-10).** Which product a model runs under is the model's: `neuro_hnx::feature::PRODUCT_KQF` in
`required_features` says its answers were gated, and its golden files written, under the cheaper product.
`hnx-lm pack --packed --product kqf` writes the bit. A platform offers it only if its engine has the product
(`conductor_engine_entry::PRODUCT_FEATURES`) and then adds `product_path(required_features)` to every job of
that model; an image that does not know the bit refuses the file at load, it never runs it under the other
product (tested: refused without the offer, and the bit is under the signature). The two CM5 gate models are
re-signed with it: the payload is byte for byte the one a device already holds, only the 17,954-byte prefix is
new, and through the entry both give the golden answers they gave before (explainer, and both investigation
calls). Stack: the entry used 10,552 bytes then (10,488 before the cheaper product); 11,464 on 2026-12-08, against a budget of 12,288 (`p0_worker.rs`, test model).

**On the CM5 (HomePods, 2026-12-06, #2029 and #2041, one run, three worker cores).** The kernel offers the bit,
keeps `product_path` with the model slot from the header it verified, and adds the two-part flag itself. With
the re-signed files and nothing in a job naming a product:

| | role-signed files (exact product) | re-signed files (cheaper product) |
|---|---|---|
| explainer reference job | 93.4 s | **76.4 s** |
| ms per prompt pass / per answer token | 934 / 152 | 743 / 132 |
| investigation job | 75.6 s | **60.7 s** |
| answers | golden | golden (586 and 85 bytes, byte-identical) |

An image from before KR-10 refuses the re-signed files, as designed. The QEMU row `[P-model-product]` compares
answers under each product with `tok_build::tiny_qwen3_gguf_kq_seeded` (one bundle under two headers). This is
the bench device and the gate models (bench key); the release files get the bit when the vendor key exists.

**With the two exact speed-ups below, and the two-part flag on every job (HomePods, 2026-12-06, #2051, CM5 at
2.4 GHz, one run a row, every answer golden).** The explainer's reference job: 76,399 ms before, **74,087 ms**
with both (716 ms a prompt pass, 129 ms an answer token): 3.0 % on the device, against about a tenth of a
prompt pass on the build host. Core 0 now adds the two-part flag to every job when two helpers serve: the
investigation job 60,677 to **57,999 ms**, the explainer job inside `[P-model-two]` 80,113 to **74,077 ms**.

**Where a prompt pass goes, and one thing tried and not taken (build host, 2026-12-06).** A sampling profile
of the reference job's prompt phase under the cheaper product: the two K-quant products 55 % (`Q4_K` 46,
`Q6_K` 9), attention 24 % (scores and bookkeeping 17, the weighted sum of V 7), SwiGLU 8, input quantising 4,
RMS norm 4. The pass size is already the kernels' maximum (16). Tried: dropping every cached position whose
attention weight is below 2^-16 of the sum, which the exact code makes cheap because a zero weight is not read.
It keeps 35 % of the positions (10 % at 2^-12) and the prompt pass takes the same time (381 ms against 381,
372 at 2^-12, on a busy host), because the cost of attention is the scores, which every position needs. It
also changes the reference answer (832 bytes against the golden 586). Not taken, and not worth a gate. What
would shorten attention is scores at 15 bits in place of 31 (four to eight products an instruction in place of
two); that changes the numbers, so it would be a third product with fidelity and Neuro's gates, for at most
about a tenth of the prompt phase. Not started.

**Attention scores at 15 bits: an experiment, in no build (2026-12-06).** The cargo feature
`neuro-kernels/attn15` quantises the query of each head to 15 bits in place of 31, so a score is a sum of
16-bit by 16-bit products (four a multiply instruction in place of two). It changes the numbers. What it does
to answers, explainer model under the cheaper product, build host:

| | with the feature |
|---|---|
| reference job (586 bytes) and both investigation calls (85 and 80 bytes) | the same bytes |
| seven windows: verdict, severity, next step | the same on all seven |
| seven windows: the whole answer | the same bytes on two, other wording on five; confidence 75 to 85 on one; one evidence id and one entity fewer on one |
| one window | the answer reaches the token bound before it closes, where the exact scores' answer closed |

Time, build host, quiet, five alternating runs of the reference job, every run within 1 ms of these: a prompt
pass 358 ms against **329 ms**, an answer token 45 ms against **42 ms**, the job 33.4 s against 30.8 s: 8 %
of each phase. The two exact speed-ups above kept a third of their build-host gain on the device, so the
expectation there is about 3 % of the reference job (2 s of 74), for a third product that would need Neuro's
explainer gate, a feature bit and re-signed files. **Not a product, and dropped as one (2026-12-07).** The CM5
row (HomePods, #2092): 71,659 ms against 74,087 ms for the reference job, 3.3 % (3.6 % of the prompt phase,
2.3 % of the answer phase), the answer byte-identical. The build host had said 8 %; as with the two exact
speed-ups the device keeps under half. 2.4 s of 74 does not pay for a third product. It stays a bench
feature and nothing more (the operator's word the same day). A bench image takes it with the feature `conductor-engine-entry/attn15`. `tests/hp_attn15.rs` (run with `--features attn15`) holds the NEON form to
the scalar one.

**SwiGLU four times cheaper, the same bits (2026-12-06).** `hp::swiglu` took 9.8 ns an element on the build
host: two branches on the sign of the data and 128-bit signed arithmetic around one division. For values
below 2^31 in magnitude (every value a model produces) it now runs in unsigned 64-bit arithmetic with the
signs applied at the end: 2.4 ns, and `hp::swiglu_reference` keeps the defining form, which a test compares
bit for bit over a dense sweep, random values and the hand-over bound. The reference job gives the golden
bytes; old and new alternated three times on a busy host gave 495, 567, 484 ms a prompt pass against 412, 522,
417. The reference also no longer overflows 128 bits on values no model produces (`|a · b|` above 2^96): it
saturates.

**RMS norm, the same way; attention's bookkeeping, tried and not kept (2026-12-06).** `hp::rmsnorm` has the
same unsigned form for values below 2^30: 5.0 ns to 2.9 ns an element on the build host, compared bit for bit
with `hp::rmsnorm_reference` over vectors, gains and epsilons of every size (`tests/hp_rmsnorm.rs`).
`hp::exp_neg` and SwiGLU now share one definition of the exponential on a magnitude (`tests/hp_exp.rs` against
the defining arithmetic). On the whole job this is within the noise of a busy host (about 1 %). The same
treatment of the per-position arithmetic in attention (the score's rounding shifts, the weight's) measured no
gain at all, 30 µs for one head over 1,200 positions before and after, and was not kept: attention's time is
its two long loops, the scores and the weighted sum of V. Input quantising for the cheaper product is 1.1 ns
an element and was left alone.

**For Neuro's gates: the engine behind a chat-completions endpoint (`gate-serve`, build host only).** Neuro's
gates score written answers with Neuro's own harness, which talks to an OpenAI-compatible server. `gate-serve
--dir DIR --model FILE.gguf --port PORT [--coarse]` serves `POST /v1/chat/completions` on 127.0.0.1 with one
model and one product per process: one system and one user message, temperature 0, the closed schema of the
context (`response_format`) or the contract's five tools (`tools`, answered with `tool_calls`), or free
decoding. A schema or tool list it does not decode under is refused, never approximated; it applies no guard.
Checked on the reference window (2026-12-05): both products return the device's golden answer byte for byte
(1,115 prompt tokens, 184 answer tokens), and the investigation model returns the golden tool call.
`gate-serve --request CONTEXT.txt [--tools] [--guard-a]` prints the request the contract implies, for `curl`.

**What this does not say** is how far the engine is behind on the CM5. The Mac core is 4.6 times faster than
the A76 on this engine; llama.cpp's own ratio between the two cores is not measured. Published figures for a
smaller model on a Pi 5, scaled by size, would put llama.cpp at about four times this engine's prompt speed
there, and that is an estimate. Only llama.cpp run on a CM5 settles it. Reproduce the reference with
`llama-bench -m ftFg-q4_k_m.gguf -ngl 0 -p 1115 -n 236 -t 1,2,3 -b 16 -ub 16`.

### How it is built (each item has its own section further down or in `KERNEL_REQUESTS.md`)

- **Several cores on one job** (KR-5). A lead core cuts each matrix product, each attention step and the
  element-wise steps into one part per core serving, and takes back any part no helper started
  (`neuro_kernels::pair::Mate`, 32 bytes; `engine_infer_kept_mate`, `engine_help`). The answer does not depend on
  how many helpers there are, or on whether they come and go. Build host: `hnx-lm entry --cores 2|3`.
- **The device's own worker core is a provider of its own, P0** (KR-11, 2026-12-07). It needs no owner switch
  and no pairing, asks for no network lease, and may be shown every data class a model may see at all; the
  capability, the worker's gate, the signed result and the ledger are the same as for any other provider.
  Before this, a job could reach the device's own model only by calling its worker core a paired LAN node
  with remote execution on, which a standalone device does not have. Build host: `hnx-lm job --local`.
- **Two models, one arena** (KR-6, operator decision 2026-12-04). The explainer and the investigation model stay
  loaded and take turns. A kept cache names its model (address, length, sampled bytes), so the engine starts
  empty when the other model takes the arena. Build host: `hnx-lm entry --with-inv`.
- **A model states its role under its signature** (`neuro_hnx::feature::TURN_EXPLAIN` / `TURN_INVESTIGATE`).
  The loader refuses it for the other turn; the kernel offers one turn per model window (#1981).
- **A model's name in a job and a capability is its signed header digest** (`Loader::model_digest`, KR-8). It
  changes with the weights, the version and the role. Agreed by the kernel side on 2026-12-05; used by `hnx-lm job`.
- **A shipped model is release-signed** (KR-9, agreed 2026-12-05): hybrid Ed25519 + SLH-DSA under a
  model-signing key of its own, as a version of a fixed model line (`explainer`, `investigation`), opened under
  `neuro_hnx::policy::ModelPolicy` with `Channel::Release`. Build host: `hnx-lm pack --release | --release-detached`,
  `--release-keys`. The operator decided on 2026-12-05 that the signer is a model-signing
  key of its own, not the boot root. A shipped device requires this signature and the
  install lock (`HQMSIG1`), both. The kernel still uses the test key, and the vendor's key pair does not exist yet.
- **The kernel may hash the model's segments itself** (`Loader::accept_hashed`, KR-7); the loader still decides
  which digest is accepted.
- **The engine is built without `strict-align`** and worker cores run with alignment checking off (KR-4). With
  the bare-metal default every 16-byte load became 16 byte loads and the job took 494 s.
- **`Q4_K_M`, not `Q8_0`:** a `Q8_0` model is 1,857 MiB and two would not fit. `Q8_0` stays the reference the
  first fidelity runs were made on; `Q4_K_M` passed whole-set fidelity (2026-11-30) and Neuro's gates (doc 59).
- **Context 4,096,** because the investigation prompt does not fit 2,048. The cost is memory (474 MiB of arena
  against 248), not time.

### Limits

- A call may compute for up to 15 minutes and its capability may live as long (`limits::MAX_COMPUTE_MS`,
  `MAX_TTL_MS`; operator, 2026-12-03, set when a job took 494 s). The explainer's answer is at most 320 tokens.
  The contract's worst case (75 prompt passes, 320 tokens) is about 271 s on one core and about 120 s on three.
  Lowering the ceiling is the operator's decision.
- If a helper core faults inside a part, the lead waits; core 0's deadline ends the job and the kernel recovers
  the workers (#1968). Since 2026-12-06 core 0 can end the wait at once: `engine_helper_lost` (a word in the
  slots) makes the lead give the part up, and the job returns `REFUSED | code::HELPER` with no answer and an
  empty kept cache, to be run again. Core 0 promises that no other helper is still inside a part when it says
  so. On the build host (`hnx-lm entry --cores 3 --lose-helpers-after-ms N`, the 4-bit explainer): the job is
  back within 0.1 s of the report, under either product.

### Tried and not adopted

- **Verified drafts for the answer phase** (an answer pass also checks drafted next tokens): 128 passes instead
  of 183 on the reference job, the same answer, but twice as slow on the build host and an estimated 10% at
  most on the CM5. Not adopted; the option exists in the decoder.
- **One model for both turns:** Neuro tried it once (doc 42) and it failed; two models stay.

### Not yet done on a device

- One whole job through the kernel's own job path (alert → window → cards → harness → capability → worker →
  verifier → ledger) with the real model.
- The packet path measured while a job runs. With three cores reading the model, this matters more.
- The rule that starts an investigation: not decided (operator and HomePods; Neuro's doc 68 has the rates).
- A model signed with the vendor's model-signing key (the tooling and the policy exist, KR-9; the key and the
  ceremony are the operator's). The notice that ships beside it is written by the packer (2026-12-07):
  `hnx-lm pack` writes `FILE.NOTICE` (`tok_build::notice`) with the file's name in a job, line, version and
  hash, the weights' licence, the base model and its licence, and the base licence's text. A release file is
  not kept on disk without a complete one (`--base`, `--base-licence`, `--base-licence-text`); a bench file's
  notice says it is not for distribution; `attach-sig` puts the final hash in. The operator supplies the
  Apache-2.0 text and Qwen's NOTICE, if upstream has one, at the ceremony: neither is in this repository.

### For the record

- First device run: 1,248 s, because every heqk image ran the A76 at 1.5 GHz until the kernel asked the
  firmware for 2.4 GHz (#1897). Then 494 s with the `strict-align` build, then the figures above.
- A cost model of the two packed kernels predicted 175 ms per answer token on one A76 core; they take 158 ms,
  and attention and the steps around the kernels take the other 86 ms. The shares per function on the CM5
  equal the build host's, so one A76 core is a uniform 4.2× slower than one Mac core.
- To check a device speed claim on the build host, build with the device's flags
  (`RUSTFLAGS="-C target-feature=+strict-align"` reproduces the old device build) and compare instructions and
  cycles with `/usr/bin/time -l`; `llvm-mca -mcpu=cortex-a76` gives the per-loop cost.

## What the owner is shown when a job ends (2026-12-07)

Until this change the harness told its host how a job ended (verdict, status, codes) but not the answer: the
summary, severity, next step, confidence, cited facts and entities never left EL0. Two pieces close that.

- **The shown answer rides with the job's end.** After a verified `Finished`, the output's payload is the
  shown answer (`view::SHOWN_V1`): severity, next step, confidence, the cited fact numbers, the aliases and the
  summary as it stands after guards E and G. The host reads it with `abi::decode_shown`, which refuses
  anything outside the contract's enums, a confidence over 100, an alias that is not a capital and digits,
  text that is not inert, and leftover bytes. Every other ending has an empty payload, as before.
- **One renderer** (`conductor_core::view::render`, `no_std`, no allocation): from the `Finished` fields, the
  shown answer and the model's signed header digest to the JSON object Mission Control's planner contract
  already reads (`answer`, `explanation { why, confidence, model }`, `change: null`, `warnings`), plus typed
  fields (`outcome`, `verdict`, `model_verdict`, `decided_by`, `status`, `severity`, `next_step`, `evidence`,
  `entities`).

What the rendering keeps honest:
- `verdict` is the one the verifier lets a page show: the device's rule's, where it has one. A model's own
  reading is `model_verdict`; `decided_by` is `rule` or `nobody`, never the model.
- A rejected answer shows no model text, and neither does a payload the host could not read.
- A refusal, an abort, a protocol violation and each investigation ending have one fixed sentence each, in the
  device's words. Rule R0's answer says a rule answered and names no model.
- `explanation.model` is `heqk-engine::` and 16 hex digits of the model's digest when a model answered, and
  says that the device answered when none did.
- `"`, `\`, control characters, `<` and `>` are escaped, so the text cannot leave its string or start markup.
- Too small a buffer gives nothing, never a cut object (`view::RENDER_MAX` is always enough).

**An investigation's steps leave the harness too (same day).** After an investigation's end the payload is
its steps (`view::STEPS_V1`): the text `Harness::write_sequence` writes, one line per model call, tools and
aliases only. `abi::decode_steps` takes it only if it is what that function can write (printable ASCII, every
line beginning `call` and a number, at most eight lines), and the rendered object lists it as `steps`. No tool
result and no free text of the model is in it.

**Fuzzed.** The two payload readers and the renderer run in the decoder fuzz (`tests/fuzz.rs`, 200,000 inputs
by default): nothing panics, every ending renders within `RENDER_MAX`, and whatever is rendered is one object
with no raw control character and no `<` or `>`.

**The engine behind the device's own worker** (`tests/p0_worker.rs`): the tiny model through harness,
capability, worker, engine and verifier on `Tier::P0` with remote execution off gives the LAN node's answer
byte for byte, asks for no lease, and its end renders with the model's name. It is the build-host form of the
gate row KR-11 step 6 asks for.

**On the build host, with the real models** (`hnx-lm job`, any form): each job ends with the line "the owner
is shown" and the rendered object, made from what the host is handed at the job's end and nothing else. With
`--local` and the device's files (2026-12-07): the explainer's reference window gives the 586-byte answer as
`answer`, `verdict` "suspicious" decided by the rule, severity, next step, eight facts and eight entities,
confidence 75 and the model's name; an investigation that is cut short (a lookup that gives nothing) says so
and still lists its steps.

Tests: `conductor-mock/tests/answer_view.rs` (9), including a drift gate that reads the UI's type file and the
route it calls. The mock kernel now checks the shown answer of every verified job in every test against what
the harness holds.

Not done, and not the Conductor's: the route itself (`POST /api/planner/incidents/:id/explain` answers
nothing on a device today), keeping a finished job's rendering for the incident it belongs to, and the page.
One thing for whoever builds the page: `InvestigateApp.tsx` multiplies a confidence of 1 or less by 100, so a
confidence of exactly 1 % would be shown as 100 %. The renderer writes 0 to 100.

## A tool's result as text (2026-12-07)

An investigation's read tools are answered by the device (`RunTool`). The harness parses and authorises the
call and writes `RESULT <tool> <alias>: <text>` into the next call's context; nothing said what `<text>` is,
and the mock answered.

- **`lookup_exposure` has its reference text, not enabled** (`neuro_contract::results::exposure_text`,
  `no_std`): Neuro's `exposure.py` `render`, byte for byte. Twenty-one vectors written by that script on the
  repository's table are reproduced (every device class, the unknown class, five product matches); a drift
  gate reads the script's fixed words. Only the table's own values pass: an id that is not an ATT&CK id or a
  CVE id, or more entries than the reference writes, is refused, and a class the table does not know is the
  unknown class. Neuro's investigation model never saw this sentence (the script was used for a timing
  figure), so no device shows it to a model before it is gated.
- **What it means** (`exposure_meaning`, agreed with Neuro): a product match supports going on; a class alone
  and the unknown class mean nothing either way. It never clears an alert.
- **Device-written results were tested the same day and failed (Neuro doc 86, #2090).** Neuro wrote sentence
  and outcome tables from typed facts for all four tools and ran its investigation model on a fresh sealed
  set, once on the authors' sentences and once on the device's: 0.517 against 0.458 overall, and the device
  cleared 35 results where the labeller cleared 62. Most of the missing ones are flows where a shape fact (a
  large upload, a local scan) overrode a stated harmless explanation (the owner's backup, the owner's
  scanner). That rule (`results::meaning`) is removed.
- **A wider finding of that run:** after any tool result, in any wording, the investigation model picks the
  right next step in about one case in five. An investigation beats "do nothing more" only through the stop
  rule. That weighs on the still-open decision of which rule starts an investigation.

- **The fresh test passed (Neuro doc 87, #2104 and #2107), and the tables are mirrored.** One rule changed:
  flows explained by the owner's registered job or by the device's own vendor endpoints clear, whatever
  their shape. On a new sealed set the device's sentences scored 0.558 against the authors' 0.550 and cleared
  0.933 of the lines that should clear; the device and the labeller typed the same outcome on 129 of 144
  lines. `neuro_contract::results::result` and `result_line` now write the sentence and the outcome for
  `lookup_reputation`, `query_flows` and `query_dns` from typed facts, and call the exposure text for the
  fourth tool. The rules differ per tool and are listed in the module's header.
- **The operator's rulings are in the tables since 2026-12-07 (Neuro's results88, gated by doc 91).** Three
  outcomes changed, each a ruling of the operator:
  - a scanner or a source of password guessing whose inbound traffic was blocked and failed every time
    clears, and the sentence says so (three typed facts from the job's own alert card: `inbound`, `blocked`,
    `all_failed`);
  - a device that asks only for its vendor's names and sends no long subdomains clears, also when the names
    look random or most lookups fail;
  - an address in the owner's internet provider's network that no feed lists clears.
  A product with no known weakness is not typed as clearing: that ruling is a stop, not an outcome.
- **These tables need the stop rule scoped by sign.** With the earlier rule (the first result typed `clears`
  ended the investigation) they stop more investigations wrongly: Neuro's doc 90 failed on that, and on doc
  91's set the old rule with these tables stopped 27 windows of several cards wrongly against 1 with the
  scoped rule. The scoped rule is in the harness since #2128 (below); **a host must not fill these facts on
  an image whose harness is older than that.** Nothing fills them today.
- **One clause more in the exposure sentence (Neuro's doc 93, passed 2026-12-08).** After "used by
  ransomware" a known class's result now says how many of the class's weaknesses CISA marks as exploitable
  automatically: `Exposure::automatable`, from Neuro's doc 92 table. Neuro's paired test on ftN found no
  harm and no effect on the model's next step (the same tool and arguments in all 120 cases); the clause is
  there for the owner's reading. Outcomes are unchanged. Drift gate: `neuro-contract/tests/results93.rs`, all
  110 vectors of `docs/research/neuro/data/results93-vectors.jsonl` written again byte for byte.
- **The result limit is 640 bytes, not 512 (`limits::MAX_TOOL_RESULT`).** With the clause the longest line of
  today's table is 498 bytes, 14 under the old limit, and a result over the limit ends the investigation as
  a failed tool. The longest sentence the module can write at all is 572 bytes (`EXPOSURE_MAX`), so now none
  is refused for its size, and eight such results still fit the prompt with the largest context (tested).
- **Drift gate** (`neuro-contract/tests/results88.rs`): all 1,639 vectors of
  `docs/research/neuro/data/results88-vectors.jsonl` are reproduced, 982 lines and outcomes byte for byte and
  657 invalid facts refused; the fixed words and thresholds are read from `results86.py`, `results87.py` and
  `results88.py`. The longest text is 384 bytes, and the largest numbers the types hold stay under the
  harness's 512.

Not done: nothing on a device fills the facts. The reputation lists, the flow baseline and the owner's
registered jobs, the DNS log's counts, the exposure table with the device's class and product are kernel
data, and the host answers `RunTool` with `ToolFailed` today. The harness takes the result's text and its
typed outcome from the host as before; these functions are what the host calls to make them. Neuro's caveat
stands: the investigation model after a result is weak (about 0.18 on lines that need a further step), and
the system beats "always none" by 0.058, through the stop rule.

**The stop rule is scoped by sign since 2026-12-07 (Neuro's doc 91, `neuro_contract::stop`).** Before, the
first tool result typed `clears` ended an investigation, whatever it was about. Now each evidence card of the
job is one sign, and a clearing result explains a card only when its alias stands on that card outside quoted
text and its tool fits the card: reputation of a remote or a domain, or the flows of an inside host, for a
connection or fan-out card; the DNS of the host, or the reputation of the domain, for a DNS card; exposure
explains nothing. The investigation stops, with no further model call, only when no result supports the
alert, every card is explained and no card was left out of the window. A clearing result that does not end
it goes into the next call like any other. On Neuro's fresh set the old rule with the new tables stopped 27
windows of several cards wrongly; this one stopped 1.

- The harness applies it in `inv_result` before anything else is decided about a result
  (`Harness::stops_cleared`), over the cards the model was shown and every result so far.
- **Drift gate** (`neuro-contract/tests/stop91.rs`): all 130 vectors of
  `docs/research/neuro/data/stop91-vectors.jsonl`, each step by step (the cards read with kind and aliases,
  the omitted count, the cards explained, the decision); the reference's patterns are read from `stop91.py`.
- **Stricter than the reference in one place, on purpose:** the reference reads with Unicode classes, this
  reads ASCII (all the card builder writes outside quotes). A card or `REST` line with a non-ASCII byte
  outside quotes makes the context unreadable, and an unreadable context never stops.
- **Changed with it:** a clearing result after a supporting one no longer stops (it did, flagged "mixed" in
  the ledger; the `StoppedCleared` record's code is now always 0).
- **"Mixed" is an outcome of its own (2026-12-08).** An investigation that ends without the stop rule (the
  model asks for nothing more, or the last check is done) after at least one result typed `clears` ends as
  `Investigation::Mixed` (6), where it ended as `NoCheck` or `Checked` before. Those two now also say that
  no result cleared anything. The owner reads: "A check found a harmless explanation, but it does not
  account for everything the alert shows. The earlier verdict stands." It is Neuro's "mixed" (doc 91: at
  least one `clears` and no stop), so the device's ledger and Neuro's tables count the same cases. The job's
  end carries the value as before (`Finished`, kind 5); no host code reads it.
- **Not done:** "mixed" (some results clear, the investigation did not stop) as an outcome of its own in the
  ledger and the owner's view. It needs a value in `conductor_core::abi`, which the kernel mirrors, so it is
  asked of HomePods first (`WORKER_CORE_SYNC.md`). Nothing on a device fills a tool result yet.

## C0 boundaries (as approved)

No change to `os/kernel` · no x86 dependency · no cloud deployment · no change to packet enforcement · no new
production crypto protocol · no remote application execution · mock worker only. (The original "no public
disclosure" boundary ended with the ADR 0067 D12 decision to publish, 2026-11-24.) Architecture record:
[ADR 0071](../../docs/adr/0071-heqk-conductor-directed-execution.md).

## No Linux, no Python (enforced)

Everything here is Rust. `conductor-mock/tests/no_linux_no_python.rs` fails if a non-Rust source appears
under `os/conductor`, if a device crate stops being `no_std` or names std, alloc, libc or a POSIX API, or
if the device binary gains a dependency. Checked on the built device binary (`el0-harness`): 10 Rust
crates compiled for the target, 0 imported symbols, no dynamic section, one syscall (heqk's
`SYS_EXIT_USER`), 0 FP/SIMD instructions.

| Crate | Runs on | Linux at run time? |
|---|---|---|
| `conductor-core`, `el0-harness`, `runtime-proof` (lib) | heqk (EL0) | **no** |
| `conductor-mock` (tests, fuzz, `measure`, `stack_bound`) | the build host only (ADR 0047 D3) | not shipped |

There is no Linux-hosted component. A reference worker for a Linux GPU machine was built and then removed
on 2026-11-24 (operator decision: everything stays heqk-native). The worker-side acceptance rules remain
as `no_std` protocol code (`conductor-core/src/worker.rs`) for a future heqk-native worker, and are
exercised by the mock in the tests. The two kernel requests that make neural computation and applications
native are in [`KERNEL_REQUESTS.md`](KERNEL_REQUESTS.md).

## neuro-engine, step 1 (N0): an integer specialist engine

A model is a data package (prototype layout `HNX0`, after Neuro doc 06): memory plan, execution plan over a
closed kernel table, weights, SHA-256 root. Admission checks everything once, including a worst-case bound
that no accumulator can overflow for any input; after that a run cannot fail, allocates nothing and does a
known amount of work. The plan is interruptible step by step.

| Gate | Result |
|---|---|
| The frozen S1 specialist shipped as a 212-byte package gives bit-identical scores and alerts to `neuro_l1`'s compiled-in code (200,003 inputs) | pass |
| 300 random 1–3 layer int8 models × 20 inputs match an independently written reference; stepping equals running | pass |
| Malformed packages refused for the right reason (17 cases, incl. overflow bound, in-place misuse, trailing byte) | pass |
| 3,000,000 mutated packages (most re-hashed so they pass integrity): no panic; 384,725 admitted and run | pass |
| Runtime Proof 001 runs S1 through the engine: identical findings to the compiled-in run | pass |

`el0-engine` (aarch64 softfloat, runs on today's heqk, no FP/SIMD grant): `.text` 8,796 B, `.data` 0,
`.bss` 131,080 B (64 KiB package buffer + 64 KiB arena, sized for the limits, not for S1), stack bound
10,880 B, 0 imports, 0 FP/SIMD instructions. Not wired into `os/kernel`.

Not in step 1: package signature verification (the kernel's job, R5), a recurrent cell, SIMD kernels
(step 2, needs KR-1 to run on the device), a language model.

## neuro-kernels, step 2: 4-bit GEMV, scalar and NEON

Signed 4-bit weights × int8 activations, in a 4-row interleaved layout fixed at pack time (Neuro docs 02
and 03), int32 accumulation per row and one integer rescale per row: no float anywhere. The engine gains
the kernel `GEMV_Q4_I8`.

| Gate | Result |
|---|---|
| Host: 200 random Q4 layers (with padding rows and columns) × 10 inputs match a reference on the unpacked matrix; unpadded shapes and negative multipliers refused | pass |
| **Bare metal, emulated Cortex-A76** (`neon-proof`, no OS): NEON + DotProd kernel identical to the scalar reference on 20,000 groups (42,251,520 MACs), edge values included | pass |
| Bare metal, through the engine: a packaged 64×256 Q4 layer, 2,000 runs, scalar output == NEON output | pass |
| The same binary on a CPU without DotProd (emulated Cortex-A57) reads the ID register and refuses (since 2027-01-01 it runs the set without SDOT instead: Cortex-A72 and A53) | pass |
| Softfloat device build (`el0-engine`): NEON module not compiled, 0 FP/SIMD instructions, `.text` 10,084 B | pass |

The NEON path exists only in hard-float builds (`aarch64-unknown-none`) and is reached only through a token
whose construction is the caller's promise that the CPU has the features and FP/SIMD is enabled: on heqk,
the KR-1 grant. Until KR-1 lands it cannot run on a device.

Not measured: speed. An emulator's timing means nothing; tokens per second need a real Cortex-A76 (CM5 after
KR-1, or a Pi 5 bench). Not built: attention, normalisation, tokenizer, sampling, the HNX loader (step 3).

```bash
cd os/conductor/neon-proof && cargo build --release && qemu-system-aarch64 -M virt -cpu cortex-a76 -m 64M -nographic -nic none -semihosting -kernel target/aarch64-unknown-none/release/neon-proof
```

## neuro-hnx, step 3: the HNX model container and streaming loader

Neuro doc 06 implemented: a 256-byte header (target, required CPU features, engine ABI, model id and SVN,
the resource manifest admission reads, SPDX licence of the weights, source and evaluation-report hashes,
an RFC 6962 Merkle root over the segments), the segment table, a signature over `SHA-256(tag ‖ header)`,
then the segments, whose concatenation is a `neuro-engine` package. The loader follows doc 06 §4 in order:
header policy → signature (the platform's; heqk: hybrid via boot-abi) → manifest to admission → segments
streamed into the reserved region, each hashed against its leaf, any order, each once → engine admission
plus a check that the manifest told the truth. `no_std`, no alloc, no `unsafe`; written for the kernel to
lift (Neuro requests R4, R5).

| Gate | Result |
|---|---|
| RFC 6962 tree: 1, 2, 3 and 5-leaf vectors; allocation-free fold | pass |
| A 512×2048 Q4 layer (528,492 B, 130 segments) streamed in order and scrambled, admitted, run: output identical to the payload admitted directly | pass |
| Refused at the right step: wrong target, missing FP/SIMD grant, engine ABI, non-allowed licence (CC-BY-NC), no evaluation report, SVN rollback; changed leaf (root); another signer; trailing byte; wrong region size, duplicate and out-of-range segments; tampered segment (load failed, region wiped, later feeds refused); a manifest that under-declares arena or work; a verified payload that is not an engine package | pass |
| **Every one of the 2,048 single-bit flips of the header**, and all 2,832 of a small prefix, refused | pass |
| 1,000,000 fuzzed prefixes and segment streams: no panic, and every prefix that differs in any byte refused | pass |
| Builds for `aarch64-unknown-none-softfloat` | pass |

Host timing (x86, not CM5): load, verify and admit 528 KB in about 1.1 ms. On CM5 the eMMC read rate
(roughly 3–12 MB/s with today's driver, Neuro doc 07) will dominate, not hashing.

Not built: the hybrid signature check (heqk's own `boot-abi` verifier is the platform's job), the kernel
side that streams segments from storage into a reserved, read-only region (R3, R4), the `hnx-compile`
converter for specialist models, and the A/B update channel for models (an open question in doc 06).

### One load path: a language model from the same container

The container now carries a language model too, so there is one way a model reaches the engine.

- **Payload kind** (header byte 208; earlier files have 0 there and are engine packages): `ENGINE`, or `GGUF_LM`,
  a GGUF file the integer engine binds. A language-model payload may be up to 8 GiB.
- **No staging copy:** `Loader::accept_in_place` verifies a segment the storage driver read straight into its
  place in the reserved region. A load needs no memory beyond the region and the loader.
- **Admission cannot be lied to:** `neuro_gguf::hnx::admit` opens the verified file and recomputes the manifest
  from it (context, KV state, scratch arena, tensor bytes). A signed header that under-declares any of them is
  refused. The build side uses the same function.
- **Build host tool:** `tok-build --bin hnx-lm`: `pack` wraps a GGUF file (as a bundle, below) and signs it; `run` does what a heqk
  server would: verify, reserve, read and verify in place, admit, bind, answer.

| Gate | Result |
|---|---|
| A signed language model (tiny Qwen3) loads segment by segment in place, is admitted, and the engine produces the same tokens as from the file | pass |
| A manifest under-declaring the arena, the KV state, the bytes per token or the sessions; a context beyond training; another architecture | refused |
| Not every segment; one changed byte (the load fails and the region is wiped); the wrong payload kind in either direction; another signer; an unknown kind byte | refused |
| In-place verification: any order, each once, mixed with copied segments; same refusals as the copying path | pass |

**Neuro's ftFg (Qwen3-1.7B, Q8_0, 1.83 GB) through this path, on the build host** (Apple M5 Pro, NEON; a test
key; not a device number): packed into 875 segments of 2 MiB in 7 s. Opened and signature-checked in under
1 ms; 1,749 MiB read and verified in place in 3.2 s (hashing at 583 MiB/s, the plain `sha2` crate); admitted at
context 4,096 (KV state 472 MB, arena 25 MB); asked the capital of France, it answers `Paris` in its JSON
habit. 0.06 s per token in the GGUF layout and 0.03 s in the packed layout, prompt included. One changed
weight byte: segment 429 refused and the region wiped. A changed header byte or another key: refused at open.

**The bundle (payload kind `LM_BUNDLE`, `neuro_gguf::bundle`): nothing derived on the device.** A GGUF file is
not enough on a device with no float and no build tools: the tokenizer needs its Unicode and merge tables and
the decoder needs the RoPE table, which takes trigonometry. The bundle carries both beside the model under the
same signature: four sections in a fixed order (model file, tokenizer tables, RoPE pairs, packed matrices; the
last may be empty), each starting on a 64-byte boundary. Admission checks that the tables fit the model (RoPE rows for the context and head
size; tokenizer tables that parse and have the model's vocabulary). The tokenizer is read where it lies; the
RoPE table is copied into the arena admission already counts. `hnx-lm pack` builds a bundle by default.

| Gate | Result |
|---|---|
| A signed bundle loads in place, is admitted, and the engine runs from its tables: same tokens as from the plain file with the same table | pass |
| RoPE rows for another context; a tokenizer with another vocabulary; bytes that are not a tokenizer; an under-declared manifest | refused |
| Layout: wrong magic, version, section count, kind or order; a non-zero reserved field; a non-canonical offset; a wrong length; bytes after the last section; non-zero padding; a RoPE table that is not whole pairs | refused |
| A bundle labelled as a bare GGUF payload, and the reverse | refused |

ftFg as a bundle on the build host: the tokenizer tables add 4.07 MB and the RoPE table 2.10 MB to 1.83 GB;
878 segments; read and verified in place in 3.2 s; the run uses no build-host helper and answers `Paris` at
0.05 s per token (GGUF layout) and 0.03 s (packed).

**P0 as a session (`neuro_gguf::p0`): one forward pass per call.** ADR 0060's amendment (W3, stage S2) puts
the engine on a compute-role worker core that never allocates, gets its memory from core 0 before it starts and
is driven over rings. `p0::sizes` says from the model's hyperparameters exactly what memory a session needs;
`Session::open` binds an admitted bundle into that memory; `Session::advance` does one pass over the weights
(a prompt batch fed, or one token generated) and returns, so a job can be paced, preempted or cancelled between
passes. Greedy decoding; the tokens are those of `Model::generate`.

| Gate | Result |
|---|---|
| A session's answer equals whole-answer generation, token for token, at prompt batches 1, 2, 4 and 16; a prompt of n tokens takes ceil(n / batch) passes, then one pass per token | pass |
| A second job on the same session and memory; a cancelled job stops and keeps what it produced | pass |
| Any one of the nine memory slices one element short, a batch of 0 or 17, an empty prompt, a prompt that fills the context, a bare GGUF payload (no tables) | refused |
| The manifest's KV state equals what the session takes; its arena covers the session's scratch and RoPE table | pass |

ftFg as a session on the build host (NEON, batch 16; not a device number): 24 prompt tokens in 2 passes, then
one pass per token at a median of 66.9 ms, p99 69.1 ms, max 69.8 ms over 47 passes. What the model needs
besides its 1.83 GB of weights, assigned up front:

| Context | KV state | Scratch and RoPE | 
|---|---|---|
| 4,096 | 449.8 MiB | 23.4 MiB |
| 2,048 | 224.9 MiB | 22.4 MiB |
| 1,024 | 112.4 MiB | 21.9 MiB |

The context is the lever on memory: Neuro's cards are budgeted at 512 tokens, so a triage job fits a context of
1,024 with room for the system prompt and the answer only if that prompt is short; the right cap is to be set
with Neuro, not assumed.

**Under the answer contract, pass by pass.** `neuro_lm::decode::ClosedRun` makes at most one pass per call, with
the pruned head and verified drafts; `generate_closed` is now that run looped to the end, so every earlier test
of it stands, and `tok-build/tests/decode.rs` also drives it pass by pass (same tokens and counters in five
option sets). `p0::Session::start_closed` runs such a job in the session's memory (tested against
`generate_closed` on a tiny model).

**One triage job as the device runs it (`hnx-lm triage`), ftFg on the build host.** One of Neuro's synthetic
windows (10 fact cards, 1,202 bytes of context) through guard A, Neuro's contract prompt, the session under the
contract, and back through the contract parser and guard E:

| | Plain | Pruned head + drafts |
|---|---|---|
| Answer | 236 tokens; verdict `suspicious`, 8 facts and 8 aliases cited; **valid under the contract**; guard E finds no carried text | the same count |
| Prompt | 1,115 tokens in 70 passes, 88 s | the same |
| Answer passes over the weights | 235 | 168 (20 with a pruned head; 67 of 260 drafts accepted) |
| One pass | median 140 ms, p99 149 ms, max 156 ms | median 140 ms, p99 1,084 ms (a draft pass computes eight full heads) |
| Whole job | 121 s | 145 s |

Apple M5 Pro with NEON, a test key, not a device number. What it shows that a device number will not change:
- **The prompt is most of the job.** 1,115 tokens for 1,202 bytes of context: Neuro's system prompt and the
  closed schema with its id lists. About 264 of them come before the first per-request id and are the same in
  every job, so their KV state could be computed once and kept. The rest is per request. Any change to the
  prompt is Neuro's, because the prompt is what was measured.
- **A pass costs more as the context fills** (67 ms at 24 tokens of context, 140 ms at about 1,200): attention
  reads the KV cache.
- **Drafts were made cheaper on 2026-12-07 and still do not pay; they stay off.** A draft pass used to compute
  a full output head for each of its columns. Now each column computes only the rows its own grammar state
  allows (`qwen3::Head::Cols`), a pass carries at most one full-head column, and a draft copied from earlier
  text starts at one token and grows by two only after a draft that held. The answers are the same bytes
  (tested; three windows with ftFg). Build host, one core, the window above: the answer phase takes 9.8 s with
  no drafts, took 15.2 s with drafts checked against full heads and takes 11.9 s with the new ones. The reason is in the counters
  the run now prints: over three windows 70 % of the drafts from grammar-forced text are accepted (49 of 71),
  but forced text is only about a tenth of an answer's tokens; of the drafts copied from earlier text few are
  accepted (61 of 161, 38 %). On three CM5 cores, where one more column costs about 82 ms of arithmetic and a saved
  pass 152 ms, drafts need more than about half accepted to break even (an estimate from HomePods' figures,
  not a device run). The limit is how well the next token can be guessed without the model, not the cost of
  checking the guess.
- **Drafts cost more than they save where compute is the limit**, as measured before on x86, and they make one
  pass several times longer. For a job that must be paced between passes, the plain mode has the tight bound.
  On the CM5 one core is bound by arithmetic; on three cores the answer phase is bound by memory, and drafts
  were tried there on paper and on the build host and not adopted ("On the device", 2026-12-04).

**Agreed with Neuro on this evidence (2026-11-28):**
- **The admitted context is 2,048.** Neuro's largest measured prompts are about 700 tokens with answers of up to
  700; this denser window is 1,115. A job whose prompt leaves less room than the answer bound is refused
  (`start_closed`), never cut short. At 2,048 the session takes 247 MiB up front besides the weights.
- **The prompt's text does not change** (the schema's place in it was trained and gated). What is the same in
  every job is not fed twice: a session keeps the tokens its KV cache was computed from, and a job that starts
  with the same tokens begins after them (`Session::reused`). Position i of the cache depends only on tokens
  0 to i, so the answer is exactly that of a fresh session (tested on five consecutive jobs).

Three of Neuro's windows, one after another in one session at context 2,048 (pruned head, no drafts): each answer
valid under the contract, no carried text. The first job feeds 1,115 prompt tokens in 87 s; the next two find
293 tokens already in the cache and feed 657 and 892 in 54 s and 80 s. Whole jobs: 120 s, 83 s, 113 s; an answer
pass stays between 129 and 143 ms at the median and under 160 ms at worst.

**The packed layout is the stored form.** A bundle's fourth section holds the model's matrices in the packed
layout (`neuro_kernels::q8`), in a fixed order, each on a 64-byte boundary; the GGUF section then keeps only the
metadata, the tokenizer's source and the norm vectors. The device runs the fast kernels with no packing at load:
packing 1.9 GB there would need both copies in memory. Admission checks that the section is exactly this
model's matrices; the engine's own check validates every record when the model is bound.
`hnx-lm pack --packed` builds it.

| Gate | Result |
|---|---|
| A packed bundle of the tiny model gives the tokens of the unpacked one; the file left has the metadata and norms and none of the eight matrices | pass |
| A packed section 64 bytes short or long; a file with no matrices and no packed section | refused |

ftFg packed (build host, context 2,048): the model file shrinks to 6.4 MB and the packed section is 1.94 GB
(929 segments, read and verified in place in 3.3 s). One pass per token at short context: 32 ms, against 67 ms
in the GGUF layout. The three windows above: 85 s, 60 s and 85 s, against 120 s, 83 s and 113 s; an answer
pass at about 1,200 tokens of context takes 97 to 111 ms at the median (attention over the KV cache is now the
larger part). The answer to the second window is byte for byte the answer of the unpacked layout in a fresh
session.

**Attention reads the cache in the order it lies in memory (2026-11-28).** `hp::attend` built each of a head's
128 outputs by walking every cached position, so the V vectors of a head were crossed 128 times at a stride.
It now adds one position after another into the output, reads each V vector once, and skips positions whose
weight is 0. The sums are integer sums, so the numbers are the same: `attention_gives_the_reference_numbers_exactly`
(`neuro-lm/tests/qwen3.rs`) holds the first form as a reference and compares 33 cases bit for bit, including
the largest values the types allow. One head over 1,200 positions: 167 µs before, 55 µs after (build host).

ftFg, the three windows above, same host, same bundle, old and new binaries: **the same answer bytes on all
three**. From an empty cache 63.3 s, 68.2 s and 51.5 s, against 85.4 s, 92.6 s and 68.8 s: about a quarter
less. With the cache kept between jobs: 63.8 s, 59.5 s and 43.5 s. The kernel is plain Rust with no `unsafe`
and no new kernel set, so core 0's soft-float build gets the better order too. Host numbers, not device numbers.

**Attention with widening multiplies on a worker core (2026-11-28, later).** A profile of a real job showed
attention still at about half of every pass, and the compiled kernel had no vector multiply in it: the compiler
does not vectorise an `i32 × i16 → i64` sum. `hp::attend_with(simd, …)` takes the kernel set, and its NEON form
does the two long loops by hand: the query against every cached K, and the weighted sum of V four cached
positions per pass over the output. It needs NEON only, not the dot-product extension. `hp::attend` is the same
function with the scalar set, so the soft-float build is unchanged. The reference test now runs both kernel sets
over 45 cases, odd head sizes included: bit for bit the first form. One head over 1,200 positions: 58 µs scalar,
31 µs NEON (167 µs this morning).

ftFg, the same three windows, same host and bundle: 41.8 s, 44.4 s and 35.8 s from an empty cache, and 42.1 s,
37.2 s and 28.9 s with the cache kept between jobs. This morning the same jobs took 85.4 s, 92.6 s and 68.8 s.
The third window's answer is the same bytes from this morning's binary, from the NEON path and from the scalar
path. Stack of the entry: unchanged (8.8 KiB). Host numbers, not device numbers.

**The small per-token steps in 64-bit arithmetic (2026-11-29).** A profile after the attention work: the weight
multiply 57% of a job, attention 23%, and 12% in two small steps that did 128-bit arithmetic for every value:
`q8::quantize` (a 128-bit division per activation, 8%) and `hp::rmsnorm` (4%). Both now use one 64-bit operation
per value whenever the numbers fit, which is every real vector, and keep the 128-bit form for the rest
(`quantize`: a block whose largest value is 2^56 or more; `rmsnorm`: a product that does not fit 64 bits).
`quantize_reference` and `rmsnorm_reference` are the 128-bit forms; a test compares them with the new ones over
6,000 cases: every bit length up to 63, the 2^56 boundary on both sides, exact ties, `i64::MIN`, and gains of every
size. The numbers are the same bit for bit, and the test fails if either new form is off by one.

ftFg, same host and bundle, one run each: 33.7 s (was 36.0 s) and 40.2 s (was 41.4 s) from an empty cache; the
same answer bytes. So 3 to 6%, and the profile is now: weight multiply 58%, attention 25%, SwiGLU 7%, quantize
5%, RMSNorm 3%. What is left is mostly the weight multiply, which reads all 1.86 GB of weights for every token.

**The investigation turn as a worker-core job (2026-11-29).** A worker core could answer only the explainer's
turn. `core_job::op::ENGINE_INVESTIGATE` (0x0102) is the investigation turn with the same windows, header,
progress and cancel: `Session::run_tool` gives the tokens of `decode::generate_tool` (free text, or one tool call
under the tool-call grammar), with the cache reuse and the per-pass cancel of the explainer's job, and
`P0Executor::investigate` holds it to Neuro's 300 tokens and refuses a context with no fact card. It goes through
`engine_infer` and `engine_infer_kept` unchanged (the op is a field of `InferArgs`). ftM through the entry: a
valid `lookup_reputation` call first; after a clearing result, plain text and no call; the second call reuses
1,054 prompt tokens from the kept cache and gives the same bytes. Details in `NEURO_ALIGNMENT.md`, last two sections.

**An investigation end to end (2026-11-29, later).** The capability now names the turn: `cap::op::INVESTIGATE`
for every call of an investigation job, `INFER` for the explainer's, and a node's engine answers each under its
own rules. So an investigation runs through harness, signer, capability, node and engine, not only against
canned replies. `hnx-lm job --investigate` runs one on a real model, with this host answering the tools. ftM on
one beaconing card: with the result typed `clears`, one model call and `stop: cleared by the tool`; with results
typed `supports`, four calls ending at the step budget, the last two repeating a check. Both sequences are in
`NEURO_ALIGNMENT.md`.

**4-bit weights, first step: the reference kernels (2026-11-29).** Neuro's doc 59 found that both models pass
their gates at llama.cpp's `Q4_K_M` (about 60% of the `Q8_0` bytes), and that is the one 4-bit format taken
forward. Such a file holds `Q4_K` and `Q6_K` tensors; the engine read only `Q8_0`. `neuro_kernels::kq` is the
scalar reference for both: llama.cpp's layouts, the activations `q8` already uses, exact integer terms on a grid.
Its decoding is llama.cpp's bit for bit (checked against gguf-py on generated blocks), and a row is the f64
product of the same operands. Not bound to a model yet; no NEON form. `Q8_0` stays the shipped format. The
steps that follow are listed in `NEURO_ALIGNMENT.md`, last section.

**4-bit weights, second step: a `Q4_K_M` file binds and runs (2026-11-29).** `neuro_lm::qwen3::Mat` carries the
matrix type (`kq`: none for `Q8_0`, else `Q4_K` or `Q6_K`), and `neuro_gguf::qwen3` binds a file whose matrices
are any of the three; admission checks the bytes, the shape (a multiple of 256 columns), the scales and the
exponent of each. The embedding lookup, the matrix products, batches and the grammar-pruned head all run on the
reference kernels. Both staged files run on the build host: on `ftFg-q4_k_m.gguf` the integer engine picks the
token of an f64 runtime reading the same bytes at 40 of 40 steps (logit 1 − cosine 2.7e-4 mean, the `Q8_0` file
gives 2.6e-4) and writes the answer the `Q8_0` file writes. It is slow, as a scalar reference is: 1.03 s per
token on one host thread against 0.29 s for `Q8_0` scalar. No packed section, no bundle, no NEON form; `Q8_0`
stays the shipped format.

**4-bit weights, third step: NEON kernels (2026-11-29).** `neuro_kernels::kq` has NEON forms of both types
(`row`, `matvec`, `matvec_multi`, `matvec_rows`): SDOT on the GGUF bytes as they are, four rows per read of the
activations, with the reference's own scale and grid arithmetic, so every value is the reference's bit for bit
(19,576 row values over random blocks, extremes and batches; the model's logits and KV cache equal under both).
On the build host `ftFg-q4_k_m.gguf` runs at 0.13 s per token on one thread, 8 times the scalar reference, and
about half the speed of `ftFg-q8_0.gguf` on its GGUF-layout NEON kernel (0.064 s). So today 4 bits buy memory
(1.1 GB against 1.8 GB per model), not speed, on this host; the device was not measured then (it is now: "On the device").
The step after FIDELITY is a packed layout with pre-decoded scales, as `Q8_0` has. `Q8_0` stays shipped.

**4-bit weights, FIDELITY (2026-11-29).** Against Neuro's llama-server on exactly the two staged `Q4_K_M` files,
5 spent cases per model: FAITHFUL on both, on the Metal server that ran Neuro's gates (the recorded result) and
on the CPU path (a diagnostic). No disagreement beyond a near-tie in 866 explainer steps and 109 investigation
steps; all 5 investigation turns equal the server's tokens. The sample is small; a whole-set run comes with the
packed layout. Table in `NEURO_ALIGNMENT.md`, last section.

**4-bit weights, packed layout (2026-11-29).** `neuro_kernels::kqp` packs `Q4_K` and `Q6_K` matrices four rows
to a record with the scales decoded, as `q8::pack` does for `Q8_0`: lossless (every row unpacks to its exact
GGUF bytes), +3.8% bytes on a real file, and the scale arithmetic in vector code. Every value, scalar or NEON,
is the GGUF reference's bit for bit. `ftFg-q4_k_m.gguf` on the build host, one thread: 0.047 s per token packed
against 0.135 s on the GGUF layout; the packed `Q8_0` file runs at 0.033 s. So a 4-bit token now costs about 1.4
times an 8-bit one here, for 1.14 GB of weights instead of 1.94 GB. `Q8_0` stays shipped.

**4-bit weights, the bundle (2026-11-30).** A bundle can now carry a packed `Q4_K_M` model. Its fourth section
is of a second kind, `bundle::PACKED_K`: a table with one type per matrix (`Q8_0`, `Q4_K` or `Q6_K`), then the
matrices in the same order and alignment as before. The table is needed because the GGUF section no longer
lists the matrices. A model whose matrices are all `Q8_0` keeps the one form it had, and its bundle is the same
bytes as before. `hnx-lm pack --packed` picks the form from the file; the device's calls (`admit`,
`reopen_bundle`, `Session::open`, `engine_infer`) are unchanged. A signed `ftFg-q4_k_m` bundle sets aside
1,348 MiB (model 1,101, arena 248) where the `Q8_0` one sets aside 2,105; one explainer job through the worker
entry took 54.8 s against 35.7 s for `Q8_0` on the build host.

**4-bit weights, whole-set FIDELITY (2026-11-30).** On the packed layout, against Neuro's llama-server on
exactly the same files: `ftFg-q4_k_m.gguf` is FAITHFUL on all 270 cases of dev v8 (39,899 steps, 187 near-ties,
none beyond) and `ftM-q4_k_m.gguf` on all 150 cases of inv-blind v1 (2,908 steps, 1 near-tie, none beyond).
Details in `FIDELITY.md`. `Q8_0` stays the shipped format; no CM5 number exists for `Q4_K_M` yet.

Still open in this path: the
signature is Ed25519 with a test key; release signing and the hybrid scheme are the platform's. The tables are
covered by the signature and are not re-derived: the device cannot compute a cosine.

### The worker's compute is the engine (`conductor-p0`)

`conductor-worker` checks the capability, makes its replay mark durable and signs the result; what it runs is an
`Executor`. `conductor-p0::P0Executor` is that executor on a heqk node: one admitted model in one P0 session.

- It serves one model digest and `infer` only. Anything else gets an ERROR frame.
- The answer is closed over the facts and aliases of the context the device sent. The executor reads them from
  the prompt (between the user framing's head and its question) with the device's own rule
  (`neuro_contract::context_ids`). A prompt without that block, or with no fact, is refused: the node never
  decodes outside the contract.
- An answer that does not fit the output the capability allows is an error, not a cut answer.
- The session keeps the prompt's identical start between jobs, so a second job feeds only what differs.

`conductor-mock/tests/p0_worker.rs` runs the whole path with no scripted answer: the device harness, a signed
capability, the worker, a signed bundle loaded in place and admitted, the engine session, the signed result, and
the device's verifier. The model there is a one-block test model whose weights are all equal, so the contract
alone shapes its answer. A job that requires no citation verifies as valid; the same answer on a job with a
required fact is held back by the verifier as incomplete; a second job reuses the cached prompt start; another
model digest is refused before anything is decoded.

**The engine as a worker-core job (`conductor_p0::core_job`, ADR 0060 stage S2).** HomePods' worker executive
(`os/kernel/worker`, draft #1644) gives a worker core a closed job vocabulary, `Job { id, op, a, b }` in and
`Done { id, status, value }` out, and leaves the compute engine to be added as a new op. This is that op's body,
written against slices, with no address arithmetic and no `unsafe`: `ENGINE_INFER` takes the prompt at offset
`a`, length `b` of the read window core 0 granted, writes a 16-byte header of counters and then the answer to
the result window, and returns the answer's length. Core 0 does not wait inside the job: it reads a progress
word (answer tokens so far) and may set a cancel word, both looked at after every pass over the weights. A
cancelled job returns nothing of its answer, and the core serves the next job normally. A range outside the
window, bytes that are not a prompt and an answer that does not fit are refused with a status. The test checks
all of that and that the answer equals, byte for byte, the one the capability path gives on other kernels. The
crate is `no_std` with no allocation, no float and no `unsafe` (it is in the no-Linux gate); its bare-metal
build was not run on this host, which has no bare-metal target installed. What remains is kernel side: calling it from the executive's
loop on a core with FP/SIMD enabled, and granting the model region and the windows.

**The engine fits a worker core's memory map (S1b, #1654).** Since S1b a worker core runs on private page tables:
kernel `.text` and `.rodata` read-only, its own area (rings, context, a 16 KiB stack) read-write, the shared data
window read-only, and kernel `.data`/`.bss` unmapped. What the engine job touches, and where it has to live:

| What | Access | Region on a worker core |
|---|---|---|
| Engine code and its constant tables | read, execute | kernel `.text` / `.rodata` |
| The signed bundle (weights, tokenizer tables, RoPE pairs) | read | model region, granted read-only by core 0 |
| The prompt (`a`, `b` of the job) | read | the shared data window (read-only is enough) |
| Session memory (`p0::Mem`: KV state, work buffers, token lists; sized by `p0::sizes` before start) | read, write | a region core 0 grants read-write to that worker only |
| The result (16-byte header, then the answer) | write | **not** the shared data window, which a worker cannot write: the same granted read-write region, or the worker's own area |
| Progress and cancel words | write / read | the worker's own area (core 0 reaches it) |
| Stack | read, write | the worker's own 16 KiB |
| Any global | none | the engine has none |

| Gate | Result |
|---|---|
| No writable global in the nine crates whose code runs on a worker core: no `static mut`, no `static` with an atomic, cell or lock type, no once-cell, no thread-local (`no_linux_no_python.rs`) | pass |
| Those crates depend only on each other and on two reviewed crates at pinned versions and features (`sha2` 0.10.9, `ed25519-compact` 2.3.1, no default features); `sha2-asm` is not in the lock file | pass |
| The engine job's stack, measured by painting the stack before the call, optimised aarch64 build: about 5.9 KiB with either kernel set, against a 12 KiB budget of the worker's 16 KiB; the same answer on both | pass |

Three things for the kernel side to know:
- The stack bound holds for an optimised build. An unoptimised build of the same job used 28 to 29 KiB here, so a
  debug kernel would overflow a 16 KiB worker stack. Measured on the test model; Rust has no variable-length stack
  arrays, but the real model's figure belongs to the first S2 run.
- `sha2` keeps one writable flag where it detects CPU features at run time (`cpufeatures`: a static `AtomicU8`).
  On aarch64 that is only with its `asm` feature, which is off here. On x86_64 it is always there, so on that tier
  hashing must stay on core 0 or the crate needs `force-soft`. The engine job itself does not hash.
- The result cannot go to the shared data window as S1b maps it; see the table.

**One call over raw regions (`conductor-engine-entry`, ADR 0060 S2b).** S2a (#1656) runs a separate hard-float
engine image on a worker core: no `.data`, no `.bss`, one C-ABI entry, integers and pointers only. HomePods asked
what `core_job` needs passed in and whether it can be such an image. This crate is the answer in code. `run` takes
the regions as slices; `engine_infer` takes them as pointer and length (`InferArgs`, `repr(C)`) for the image's
entry stub:

| Passed in | Access | Notes |
|---|---|---|
| model region | read | the bundle payload core 0 verified and admitted; it already holds the tokenizer tables and RoPE pairs, so there is no separate table region |
| arena | read, write | all of the engine's memory as **one** byte region; `arena_need(model, limits)` gives its size with integer arithmetic, so core 0 can call it before granting; contents on entry and alignment do not matter |
| window, `a`, `b` | read | the prompt |
| result | write | 16-byte header, then the answer |
| progress, cancel, value | words | answer tokens so far; stop request; the job's value |
| limits, op, path | integers | admitted context, answer bound, the job op, the kernel set (0 scalar, 2 SDOT, as `heqk_worker::job::path`) |

Each call reads the model's structure again from the region. `engine_infer` also starts from an empty cache, so
it depends on nothing but its arguments. The only `unsafe` on the Conductor's engine path is in this crate: pointers to slices,
and the arena's bytes to their types.

| Gate | Result |
|---|---|
| Through the C entry, scalar and SDOT, arena filled with junk and started at an odd address: the same bytes as the capability path | pass |
| Refused with a status and value 0, no answer written: arena too small or empty, a cut model region, a region that is not a bundle, another context than the tables fit, an answer bound out of range, an unknown kernel set, bytes that are not a prompt, a null argument block | pass |
| Unknown op; a job core 0 had already cancelled | `UNKNOWN_OP`; cancelled, nothing written |
| Stack of the whole entry (opening the model and the session included), optimised aarch64 build, test model: about 8.0 KiB of the worker's 16 KiB, against the 12 KiB budget | pass |
| In the no-Linux gate and the no-writable-globals gate | pass |

ftFg through the entry on the build host (`hnx-lm entry`, packed bundle, context 2,048, test key, one synthetic
window): model region 1,947 MB read-only; arena 247.7 MiB; reading the model's structure again takes 88 ms; the
job 34.3 s against 34.0 s on a node's open session; **the same 818 bytes from both**. Host numbers, not device
numbers.

**One trust policy for a model (`neuro_hnx::policy`, 2026-11-29).** The kernel, the worker engine, the build host
and the tests each wrote their own answers to the loader's questions, all with the test key and the tag
`test/hnx`. `ModelPolicy` is those answers in one place; a release build and a gate differ by one value
(`Channel`) and by the keys behind the caller's verifier.

| | Release | Test |
|---|---|---|
| Signature | hybrid Ed25519 + SLH-DSA-SHA2-128s only | Ed25519 alone, or hybrid |
| What is signed | `hookprobe/model-release/v1` ‖ digest | `test/hnx` ‖ digest |
| A model id the device has no floor for | refused | accepted from SVN 0 |
| Rollback floor | per model id, from the sealed store | the table's, if the id is in it |
| Licence of the weights | LicenseRef-HookProbe-HRL-1.0 (ADR 0086), Apache-2.0, MIT unless the owner's list says otherwise | the same |

The policy holds no key and does no cryptography: it decides which scheme is acceptable, cuts the signature into
its legs, builds the message and hands both to the device's verifier. The model-signing keys are not the boot or
image keys. `policy::raise` moves a floor up only after the newer model has answered one job on the device, so a
bad update can still be replaced by the model before it; a floor is 20 bytes in the sealed store.

| Gate (`neuro-hnx/tests/hnx.rs`, `model_policy`) | Result |
|---|---|
| Release opens a hybrid release-signed model it has a floor for | pass |
| Release refuses: Ed25519 alone, either leg from another key, a test-signed model by the right keys, an unknown model id, an SVN under the floor, a licence outside the list, another target | pass |
| A signature of a wrong length never reaches the verifier (six lengths, three schemes) | pass |
| The test channel opens what the gates sign today (also checked on the worker test's own container) and refuses a release-signed model | pass |
| The floor only rises, only for a model in the table; SVN 4 is refused once 5 has answered | pass |

In these tests the post-quantum leg is stood in for by a second Ed25519 key in a field of SLH-DSA's length: what
is tested is the policy's cutting and routing. The SLH-DSA check itself is the kernel's (`boot-abi`), and the
release keys and where the floors are sealed are the platform's to decide.

**Memory from the header alone (`reserve`).** Core 0 has the model's 256-byte signed header before it has the
model. `reserve` turns four fields of that header into the two regions to set aside, in whole pages: the
read-only model region and the arena. A device without the memory refuses at once and reads nothing from storage
(ADR 0061 D4: reserve when staged, no overcommit). After the load, `arena_need` gives the exact figure, and the
caller refuses the model if it is more than was reserved: the header is a promise until admission has checked it.

| Gate (`the_header_alone_bounds_the_memory`) | Result |
|---|---|
| The reserved arena is never below `arena_need` of the loaded model, at four answer bounds, and is over it by less than the layer-table allowance plus a page | pass |
| A job in an arena of exactly the reserved size gives the capability path's bytes | pass |
| Limits that are not the header's context or are out of range, an empty payload: refused, nothing reserved | pass |
| A header declaring the largest values does not overflow | pass |

ftFg (`hnx-lm entry --reserve-only`, packed bundle, context 2,048): model region 1,856.9 MiB, arena 247.7 MiB
(35,952 bytes over the exact need), **2,104.6 MiB for one model**. Two such models side by side with one arena,
which is what Neuro's doc 56 design costs: **3,961.4 MiB**. That does not fit a device with 4 GiB of RAM beside
the kernel and its reserves; it needs the 8 GiB class and RAM above 4 GiB mapped (ADR 0061 M1). One model fits
either.

**Keeping the cache between jobs (`run_kept`, `engine_infer_kept`).** A second entry beside the first, same
arguments plus one 32-byte block the caller owns (`Kept`). The cache a job leaves in the arena serves the next
job as far as the two prompts start with the same tokens: the system prompt and the framing, for the explainer.
The state that outlives the call is the arena and that block; the engine image still has no writable data. The
stateless entry is unchanged, so a caller moves over when it wants to.

What the caller promises: the block is all zero whenever it loads a model, grants or moves the arena, or lets
anything else write to it. The engine clears the block while a job runs (a core that faults mid-job leaves
nothing kept) and writes it at the end. It checks the block against the call (context, arena address, model
length) and starts from an empty cache when they differ. It cannot check the arena's bytes: a block that claims a
cache the arena does not hold gives a wrong answer, not a fault.

| Gate (`the_cache_is_kept_between_calls`) | Result |
|---|---|
| Five jobs over three windows through the C entry, kernel sets alternating: every answer byte for byte the stateless entry's; every job after the first skips the shared start | pass |
| After a job core 0 cancelled, and after a refused prompt: the next answer is right and still reuses | pass |
| A cleared block, the arena at another address: empty cache, right answer | pass |
| The arena overwritten under a block left in place (promise broken): returns, no fault | pass |
| A null block | refused (`NULL`) |
| Stack of this entry, optimised aarch64 build: about 8.8 KiB of 16 KiB, budget 12 KiB | pass |

ftFg on the build host (`hnx-lm entry` with three windows, the full prompt the device sends, 2026-11-28): the
same bytes from both entries on all three windows. The second and third jobs skip 306 and 293 prompt tokens and
take 83.5 s and 59.8 s against 92.6 s and 68.8 s from an empty cache: about 9 s less per job. The first job gains
nothing. Host numbers, not device numbers; on a slower core the same tokens are a larger number of seconds.

Not done on this host: the bare-metal build (no `aarch64-unknown-none`
target installed here); the crate is `no_std` with no allocation and no globals, and S2a's link map is the check
that counts.

**Exact agreement, with the real engine.** The fleet's verified redundancy (`conductor_core::quorum`, ADR 0071
amendment A3) compares signed output hashes for equality, so it stands on nodes giving the same bytes. The same
file checks that on a test model with seeded weights (tokens score differently, so the answer depends on every
pass): a node on scalar kernels, a node on this host's NEON kernels, and a node that reuses a cached prompt
start from another job give byte-identical answers, and their signed votes reach agreement. A node with other
weights gives another answer and is a conflict with re-verifiable evidence that names it. This is the
host-side form of the proposed `[P-fleet-exact]` gate; across real core counts it needs the worker cores
(ADR 0060 S2).

**The real model through the same path** (`hnx-lm job`, build host, test key; 2026-11-28). ftFg from its signed
packed bundle, two jobs with the same two facts, the device's L0 verdict "suspicious":

| | Job 1 | Job 2 |
|---|---|---|
| Whole job | 26.1 s | 11.0 s |
| Prompt tokens not fed again | 0 | 453 |
| Prefill passes / answer tokens | 29 / 181 | 1 / 181 |
| Verifier | Valid, verdict suspicious, decided by L0 | the same; the same answer text |
| Ledger records; leases started/ended; worker high-water mark | 4; 1/1; 1 | 4; 1/1; 2 |

That run uses the harness's fact form of the request. With `--context FILE` the job carries a window context
as Neuro's cards write it (the window job, #1645), one job per file. Three of Neuro's synthetic windows, same
bundle, same host:

| | Window 1 | Window 2 | Window 3 |
|---|---|---|---|
| Whole job | 84.7 s | 82.2 s | 59.3 s |
| Prompt tokens not fed again | 0 | 306 | 293 |
| Prefill passes / answer tokens | 70 / 236 | 55 / 229 | 42 / 226 |
| Verifier | Valid, decided by L0 | Valid, decided by L0 | Valid, decided by L0 |

This is the path, not an evaluation: three synthetic windows say nothing about ftFg's quality. Host numbers, not
device numbers. One limit showed up: a capability allows at most 120 s of compute per call
(`limits::MAX_COMPUTE_MS`). A job fits on this host; on a CM5-class core it will not, so that limit has to be set
from the first device measurement. **Set on 2026-12-03:** 900 s (15 minutes), from the CM5's measured 493 s for the
reference window (`[P-model-real]`, A76 at 2.4 GHz); the capability's lifetime (`MAX_TTL_MS`) was raised from 5 to
15 minutes with it, because a call cannot outlive its capability.

The tests above are host tests. The node's EL0 wiring, block device
and kernel-held key are still kernel work (below).

## neuro-lm: the language-model pieces

Integer-only, `no_std`, no allocation, no `unsafe`, no float (enforced by test). Kernels in
`neuro-kernels::lm`, composed in `neuro-lm` into a decoder-only transformer: RMSNorm, grouped-query
attention with RoPE over an int8 KV cache, integer softmax, table-driven SiLU, SwiGLU feed-forward, 4-bit
weights with per-row integer rescale, greedy decoding; plus a byte-level BPE tokenizer. Fixed-point scheme:
residual Q8 (`i32`), activations Q5 (`i8`), gains Q12, rotations and probabilities Q15. KV cache and all
scratch come from the caller. Float tables (exp, SiLU, RoPE) are generated on the build host by
`neuro-build` and embedded as integers.

| Gate | Result |
|---|---|
| Kernels vs f64: RMSNorm and RoPE ≤ 1 LSB; softmax worst probability error 1.7×10⁻⁴; attention ≤ 2 LSB; SiLU table exact | pass |
| Tokenizer: identical to an independently written reference on 503 texts (random bytes and corpus slices); every text round-trips; table validation refuses later-token merges, unsorted or wrong-rank indexes | pass |
| **Whole decoder vs an independent f64 model with the same dequantised weights** (8 random 2-layer models, 256 steps): logit cosine mean 0.998, min 0.975; greedy token equal in 214 of 222 steps where f64 has a clear winner (96%). Thresholds (min cosine 0.97, agreement 95%) were set before the first run | pass |
| KV cache: incremental decoding bit-identical to recomputation from scratch, with a garbage-filled fresh cache, at prefix lengths 1–48 | pass |
| Bounds: full context, unknown token, wrong cache or scratch size → errors; shape errors caught by `check()` before any run | pass |
| **Bare metal, emulated Cortex-A76:** the same decoder (40 KB of 4-bit weights) run with the scalar path and with NEON + DotProd for 48 positions: every logit equal | pass |

What these numbers are: agreement with a float model of the SAME random weights, which isolates the error
the integer arithmetic adds. They say nothing about language quality: no trained model has been run. That
needs `hnx-compile` (converting a real small model, e.g. an Apache-licensed Qwen3.5-0.8B or RWKV-7) and then
the same comparison against the reference implementation, then the blind evaluation (Neuro doc 13).

Not built: a recurrent cell (RWKV-7; doc 13 leaves the choice to measurement), sampling beyond greedy,
grammar-constrained decoding, the engine-plan integration (the decoder is composed in Rust, not yet run from
an HNX plan with persistent state slots), and any speed number (needs a real A76 after KR-1).

## The 8-bit path and Qwen3 (Neuro's explainer architecture)

Neuro's explainer (ftFg) is a Qwen3-1.7B fine-tune that passed its gates as **GGUF `Q8_0`**, so the engine
now runs that format directly. The 4-bit Q5 path above stays for small specialists; it would clip the
activation outliers of real pretrained models.

- **`neuro-kernels::q8`**: `Q8_0` rows in the GGUF block layout, byte for byte (34-byte blocks: binary16
  scale + 32 int8). The converter will copy these bytes, not re-quantise them, so the device runs the exact
  weights Neuro validated. Activations are quantised per block of 32 (`amax/127`), as llama.cpp's CPU
  path does. The binary16 scales are decoded with integer operations. Accumulation provably cannot
  overflow (see "Packed `Q8_0` layout" for the grid that both layouts share). Scalar reference plus NEON +
  DotProd (SDOT).
- **`neuro-kernels::hp`**: 64-bit fixed point with 16 fraction bits for everything else. RMSNorm with
  binary32 gains and eps, NEOX ("rotate half") RoPE from a Q30 table, `exp` (2^(k/256) table built at
  compile time by integer square roots, linear interpolation), fused SwiGLU, and attention over an
  `i16` KV cache with a per-vector shift (15 significant bits per vector; binary16 has 11). Still no
  floating point on the device.
- **`neuro-lm::qwen3`**: the Qwen3 decoder. Per-head QK-norm, GQA, NEOX RoPE (θ from the model), SwiGLU,
  no biases, tied or separate output head, greedy generation with stop tokens. `check()` refuses wrong
  shapes and any infinite or NaN scale or gain. All memory is caller-supplied.

| Gate | Result |
|---|---|
| Every one of the 65,536 binary16 values and 200,000 random binary32 values decode exactly | pass |
| `Q8_0` GEMV: 3,000 rows (32–2,048 columns, activations from 10⁻³ to 6×10⁵ with outlier channels) equal f64 on the same quantised operands; activation scale within 3×10⁻⁵ of `amax/127` | pass |
| Fixed point vs f64: exp worst relative error 2.7×10⁻⁶; RMSNorm ≤ 1.5 LSB + 10⁻⁶; RoPE at θ = 10⁶ ≤ 1 LSB; SwiGLU ≤ 2 LSB + 10⁻⁵; attention worst error 5.5×10⁻⁶ of the largest \|V\| | pass |
| **Whole Qwen3-shaped model vs an f64 runtime on the SAME `Q8_0` weights** (3 random 3-layer models with outlier channels, 144 steps; the f64 side keeps every activation and the KV cache in f64, like a float runtime): logit 1 − cosine mean 1.9×10⁻⁸, worst 2.3×10⁻⁷; greedy token equal in 144 of 144 steps | pass |
| Refused: NaN gain, infinite weight scale, short matrix, wrong RoPE table, infinite eps; bad token, full context, wrong cache size; generation deterministic and stops on a stop token | pass |
| **Bare metal, emulated Cortex-A76:** `Q8_0` kernel scalar == NEON on 6,000 rows across every binary16 exponent; a whole 2-layer Qwen3-shaped decoder (113 KB of `Q8_0` weights), 32 positions, every logit equal | pass |
| Device crates still contain no floating point, no `std`, no Linux and no Python (`no_linux_no_python.rs`) | pass |

What this does and does not show. It shows that the integer engine computes what a floating-point runtime
computes from the same `Q8_0` weights, to about 10⁻⁷ in logits, on random Qwen3-shaped models. It does not
show quality on Neuro's model. That is the fidelity check in `NEURO_ALIGNMENT.md`: Neuro's exported GGUF,
its dev set only, against llama.cpp on the same file. One known difference: llama.cpp on a Mac runs Metal,
which does not quantise activations (its CPU path does). The tolerance for that check must cover this, and
the test above suggests the effect is small.

Not built yet: the converter (`hnx-compile`, waiting on Neuro's GGUF and answers), and any measured speed
(needs a real A76 after KR-1). The 4-row kernel is below.

### 4-row NEON `Q8_0` kernel

`q8::rows4` runs four rows at once over the GGUF layout unchanged. Each activation block is loaded once
for the four rows, and the four dot products are reduced with three pairwise adds instead of four
horizontal sums. `q8::matvec` uses it for every group of four rows, with the 1-row kernel for the
remainder. The shared scale-combine got a fast path: when the block shift is 0–16, the shifted term
provably fits an i64 and only the add is 128-bit. Proven-bounded operations in that loop use wrapping
arithmetic, so they skip overflow checks (the release profile keeps checks everywhere else). Results are
bit-identical to before: same exact sum, same real-model numbers.

When this was measured no ARM hardware was available (CM5 figures: "On the device"), so speed is given as
**executed instructions** on the emulated Cortex-A76.
`qemu -icount shift=0` makes the generic timer count instructions; this is deterministic, but it is not
cycles, and memory bandwidth is not modelled. Measured on a 512×2048 matrix with realistic scales:

| Kernel | Instructions per multiply-add |
|---|---|
| scalar reference | 9.26 |
| NEON 1-row, strict alignment (bare-metal default) | 6.19 |
| NEON 1-row, unaligned loads allowed | 1.41 |
| **NEON 4-row, unaligned loads allowed** | **1.17** |

The big step is alignment, not the fourth row. GGUF blocks are 34 bytes, and under strict alignment the
compiler splits each 16-byte load into 16 byte loads. `neon-proof` now sets up an identity MMU (device
memory for the UART, normal cacheable memory for RAM, `SCTLR_EL1.A` clear), as heqk does for EL0 servers,
and builds without `strict-align`. KR-1 now asks heqk to clear A explicitly (`KERNEL_REQUESTS.md`). What
remains per row-block is about 6 instructions of dot product and about 20 of scale arithmetic; the packed
layout below removes most of the latter.

Rough estimate, not a measurement: Qwen3-1.7B is 1.7 × 10⁹ multiply-adds per token, about 2 × 10⁹
instructions at 1.17. On one A76 core at 2.4 GHz that is about 0.3–0.4 s per token, in the same range as
reading the 1.8 GB of weights once per token from LPDDR4X. The real number needs the device.

| Gate | Result |
|---|---|
| Bare metal, emulated A76: 4-row kernel scalar == NEON on 1,676 groups; `matvec` on 3,000 matrices of 1–7 rows (4-row groups plus remainder), extreme and realistic scales, equal to the 1-row reference; a short matrix refused | pass |
| Whole Qwen3 decoder through the new `matvec`, scalar == NEON, every logit | pass |
| Real Qwen3-1.7B smoke test unchanged (same logits to the printed digit; "Paris") | pass |

### Packed `Q8_0` layout (lossless)

The scale arithmetic was the remaining cost, so weights can now also run from a packed layout
(`q8::pack`):
- **Layout:** rows in groups of four. Per group and per 32 columns there is one 144-byte record: the four
  rows' int8 weights (128 bytes), then the four binary16 scales pre-decoded to an integer mantissa and
  exponent (`i16` each).
- **Aligned:** records are 16-byte aligned, so every load is aligned and the kernel also works on
  strict-alignment targets.
- **Cheap scale arithmetic:** for four rows it is about ten vector instructions. These are an integer
  multiply, two widening multiplies, and a rounding shift (`SRSHL`) into two i64 accumulator vectors.

**Lossless and checkable.** Mantissa and exponent represent each binary16 scale exactly (−0 included).
`q8::unpack_row` rebuilds the GGUF bytes of any row exactly. So a device can keep only the packed form and
still verify it against the GGUF file's hash. Packing is the load-time step: `Mat::pack_into`, `no_std`,
no allocation. Size: +5.9 %.

**One arithmetic for both layouts.** The packed kernel needed a 64-bit accumulator. So both layouts now
compute each block term exactly and place it, with one rounding, on a per-call grid
`2^-(L − ce_max − wexp)`. Here `L = 16 − ⌈log2(blocks)⌉`, and `wexp` is the matrix's largest weight
exponent: computed once, stored with the matrix, verified by `check()`. Every term is below `2^(46+L)`
and every row sum below `2^62`, so nothing can overflow for any input. The GGUF and packed layouts give
the same numbers bit for bit.

Accuracy: on 3,000 GEMV rows (activations from 10⁻³ to 6×10⁵ with outlier channels), the worst error
against f64 is 0.500 output LSB. That is only the final rounding to 2^-16. Sizing the grid from the
matrix's real weight exponent matters: a first version sized it from the largest possible binary16 scale
and lost up to 2,883 LSB on large outputs. That was caught by the test and fixed before commit.

Executed instructions per multiply-add, same 512×2048 benchmark (`qemu -icount`, emulated Cortex-A76;
instructions, not cycles):

| Kernel | Instructions per multiply-add |
|---|---|
| scalar reference | 9.47 |
| NEON 1-row, GGUF layout | 1.62 |
| NEON 4-row, GGUF layout | 1.02 |
| **NEON 4-row, packed layout** | **0.37** |

That is about 12 instructions per four rows × 32 columns, scales included. With 0.37 instructions per
multiply-add, Qwen3-1.7B needs about 0.6 × 10⁹ instructions per token. On an A76 that is no longer the
limit: reading about 1.9 GB of weights per token is. Rough estimate, not a measurement: about
0.2–0.3 s/token, set by LPDDR4X bandwidth. **What the CM5 measures on the smaller `Q4_K_M` file:** 0.244 s per
token on one core, bound by arithmetic, and about 0.155 s on two or three cores, bound by memory ("On the device").

| Gate | Result |
|---|---|
| All 63,488 finite binary16 scales (both signs, subnormals, ±0) pack and unpack byte-exact | pass |
| Packed `matvec` == GGUF `matvec` bit for bit: 2,890 rows over 400 random matrices of 1–13 rows (padding), embedding lookups equal | pass |
| Refused: infinite scale (pack), non-canonical packed scales (5 kinds), short packed matrix, a `wexp` off by ±1 | pass |
| Whole Qwen3-shaped model: packed logits == GGUF logits at every step (host) | pass |
| **Bare metal, emulated A76**: packed (scalar and NEON) == GGUF on 3,000 matrices; whole Qwen3 decoder, GGUF scalar == GGUF NEON == packed NEON, every logit, 32 positions | pass |
| **Real Qwen3-1.7B**: 1.83 GB packed into 1.94 GB in 2.5 s; every row of every matrix unpacks to the exact GGUF bytes; packed logits == GGUF logits at all 25 steps ("Paris") | pass |

## The Qwen tokenizer

`neuro-lm::tok` is the Qwen2/Qwen3 tokenizer on the device: byte-level BPE with 32-bit ids, added tokens
(`<|im_start|>`, `<tool_call>`, `<think>`, …) matched leftmost-longest on the raw text, NFC normalisation,
and the Qwen2 pre-tokenizer pattern implemented by hand (no regex engine). `no_std`, no allocation, no
floating point, no Unicode library: the vocabulary, merges and Unicode tables (letter, number, whitespace,
NFC quick check, combining class, 2,081 decompositions, 961 compositions; Hangul is algorithmic) come in
one blob built on the build host by `tok-build` and validated at load. Every merge is checked to equal the
concatenation of its parts, so a blob cannot make a merge produce a different text.

Source for the test: Qwen3-1.7B `tokenizer.json` at revision 70d244cc (SHA-256 `aeb13307…dae4`,
Apache-2.0), kept outside the repo. The converter will read the same tables from Neuro's GGUF instead.
The reference is HF `tokenizers` (Rust, pure-Rust regex backend); nothing here uses Python.

| Gate | Result |
|---|---|
| Pre-tokenizer: 40,029 texts (random Unicode across every branch of the pattern, plus edge cases) split exactly as the model's regex | pass |
| **Whole encoder vs HF `tokenizers` on the real Qwen3 vocabulary**: 25,011 texts (chat-template prompts, tool calls, JSON evidence, code, 12 scripts, emoji, odd whitespace, glued real tokens, random text): **every id equal**, 0 refused; decoding gives back the NFC form of each text | pass |
| NFC on the device equals `unicode-normalization` on 200,000 combining-heavy texts (123,354 changed by NFC) and on all 2,081 decomposable characters | pass |
| Long pieces (16 KB of spaces, one letter, punctuation, CJK): equal to HF, 3–9 ms each on the build host | pass |
| Blob: 4.06 MB for 151,669 ids, validated in 5 ms. Refused: wrong magic, truncated, trailing byte, wrong byte token, a merge whose result is not its parts, unsorted merges; 200,000 single-bit corruptions never panic | pass |
| Builds for `aarch64-unknown-none-softfloat`; no floating point in the device crate | pass |

What validation does not do: it does not prove the blob is the right one. 73,155 of the 200,000 corrupted
blobs are still internally consistent (a changed Unicode class, an unused token's bytes). Integrity is the
HNX signature and Merkle root, as for the weights.

Known difference to plan for: llama.cpp (the runtime Neuro measured with) has its own implementation of this
pre-tokenizer and its own Unicode tables. The fidelity check should compare token ids with llama.cpp on the
dev set, not only with HF.

## GGUF reader, and the first real model on the integer engine

`neuro-gguf` reads GGUF v3 files, the format Neuro's models are exported in, directly on the device:
zero-copy over the admitted model region, `no_std`, no allocation, no `unsafe`, no floating point.
`Gguf::open` validates the whole header once:
- every length, count, type and dimension is checked, with checked arithmetic;
- tensors must be aligned, inside the data section, in increasing order and non-overlapping;
- keys and tensor names must be unique.

`neuro_gguf::qwen3` binds a Qwen3 GGUF to the integer decoder. Every matrix must be `Q8_0` and every norm
binary32, with exactly the shapes the hyperparameters imply. Anything else is refused, never converted.
The attention scale is computed with integers and is bit-identical to llama.cpp's `1.0f/sqrtf(head_dim)`.
The tokenizer is read from the same file's metadata (`tok_build::from_gguf`). So weights and vocabulary
both come from the one file Neuro hands over, and the weight bytes the device multiplies are that file's
bytes. Not taken from the GGUF: the RoPE table, which is built on the build host from
`qwen3.rope.freq_base` and shipped in the signed package.

| Gate | Result |
|---|---|
| Synthetic GGUF with every value type (u8 … f64, strings, string and integer arrays) and tensors read back exactly | pass |
| Refused for the right reason: magic, versions 1/2/4, truncation anywhere, absurd counts, unknown value or tensor type, nested array, duplicate key or tensor name, partial block, 0 or 5 dimensions, non-UTF-8 key, misaligned / overlapping / out-of-range tensor, bad alignment value | pass |
| 500,000 mutated files: no panic | pass |
| Integer `1/sqrt(n)` equals IEEE `1.0f/sqrtf(n)` for every n up to 65,536 | pass |
| Binder refuses: wrong architecture, missing layer, a well-formed `Q4_0` matrix where `Q8_0` is required, context beyond training, wrong RoPE table | pass |
| The tokenizer read from the GGUF has the same bytes for all 151,669 ids as `tokenizer.json`, and the same encoding on 20,000 texts | pass |
| Builds for `aarch64-unknown-none-softfloat`; in the no-float / no-Linux / no-Python gate | pass |

**Converter smoke test on a real model** (`tok-build` binary `qwen3-smoke`; NOT a model track, and Neuro
owns models and evaluation). Input: public Qwen3-1.7B Q8_0 GGUF, revision 90862c4b, SHA-256
`061b54da…cb1a`, Apache-2.0, kept outside the repo. The real 1.8 GB file is opened (header validated in
64 ms) and bound. A chat prompt goes through the device tokenizer and is run greedily on the integer
engine. Every step is compared with an independent f64 runtime that dequantises the same bytes.

| Prompt | Integer engine answer | Greedy token = f64 | Logit 1 − cosine (mean / worst) |
|---|---|---|---|
| "What is the capital of France? Answer in one word." | `Paris` + `<\|im_end\|>` | 24 / 25 (the miss is inside the prompt: "\n" vs "\n\n" after `<\|im_end\|>`, f64 gap 0.24) | 5.4×10⁻⁴ / 1.4×10⁻³ |
| A port-scan description (40 attempts on 22/23/80/443 in 2 s) | a fluent one-sentence answer | 81 / 81 | 3.1×10⁻⁴ / 1.4×10⁻³ |

Where the 10⁻³ comes from (`REF_DIAG=1`): llama.cpp's own CPU path is no closer to pure float. Quantising
activations exactly as it does moves the f64 runtime's logits up to 2.6×10⁻³ from float, more than the
integer engine's 1.4×10⁻³. Any two 8-bit-activation implementations differ at this level, because
per-block rounding amplifies 10⁻⁶ differences upstream. Consequence for the fidelity check with Neuro: it
must be stated in token agreement and margins on the dev set, not bit-exactness.

The answer to the security prompt is the generic public model's; this says nothing about ftFg's quality.
Speed on the build host: 1.2 s/token, scalar, one thread. That is not a device number: no SIMD, no 4-row
kernel, and x86.

## Crates

| Crate | What | Target |
|---|---|---|
| [`conductor-core/`](conductor-core/) | protocol, HP-EXEC v1, classes, tools, strict JSON, verifier, placement, ledger, harness, worker gate; signer behind `--features signer` | `no_std`, no alloc, `forbid(unsafe_code)`; clippy denies indexing, unwrap/expect/panic, unchecked arithmetic, truncating casts |
| [`conductor-p0/`](conductor-p0/) | the worker's `Executor` over the native engine session: a heqk node's `infer` | `no_std`, no alloc, no float, `forbid(unsafe_code)` |
| [`engine-entry/`](engine-entry/) | the engine job as one call over raw regions, safe (`run`) and C ABI (`engine_infer`): what a worker-core engine image links | `no_std`, no alloc, no float; the one place with `unsafe` (pointers to slices, arena bytes to types) |
| [`conductor-mock/`](conductor-mock/) | mock kernel + mock worker, the C0 gate tests, fuzzing, host timing | host only |
| [`el0-harness/`](el0-harness/) | the harness as an EL0 excursion server (no signer, no key) | `aarch64-unknown-none-softfloat`, pinned heqk nightly |

The crypto crates are the kernel's own, pinned to the kernel's versions: `sha2 =0.10.9`,
`ed25519-compact =2.3.1`.

## C0 gate — results (main @ 1ce96d52 + this branch)

| Gate item | Evidence | Result |
|---|---|---|
| Capability refusal | `gate.rs`: remote off by default; required Fingerprint without owner opt-in; Raw/Secret on any tier; P3 public-only; tiers 4 and 5 (the removed GPU VM and external API) do not decode, are not signed for, and an environment that enables them is refused; P2 refused (fleet_mesh unbuilt); unpaired worker; signer refuses Raw, unapproved classes, wrong egress profile, P2, unknown ops, KV persistence; harness refuses a blob the signer did not sign | pass |
| Replay rejection | worker gate: same capability twice → Replay (ADR 0069 counter pattern); wrong session, wrong worker, wrong tier, altered request, not-yet-valid, expired, tampered body, revoked epoch; device: frames replayed from a previous call → CapabilityMismatch | pass |
| Budget exhaustion | step budget ends a tool loop; output-unit budget caps the capability and rejects an overrun; deadline aborts even while frames arrive; silent worker times out | pass |
| Malformed responses | bad result signature, bad output hash, wrong capability id, skipped sequence, usage lie, garbage, oversize, error frame, double FINAL; 15 strict-schema cases (unknown/duplicate/reordered keys, trailing bytes, leading zeros, tab, `\u` escape, bidi override, raw control char, negative/float numbers, unknown tool, non-object) | pass |
| Fault containment | `fuzz.rs`: 2,000,000 random/mutated inputs through every decoder, no panic (panic=abort, overflow checks on); 30,000 end-to-end runs where worker frames are altered in flight: **an altered frame never produced a Verified outcome**, and every lease was ended exactly once | pass |
| Injection / data flow | ungranted tool, out-of-scope evidence → refused, counted, model told; 3 refusals → REJECTED; tool result of a class the tier may not see never reaches the worker; optional Address card withheld from P1 | pass |
| Verifier statuses | VALID (L0 decides / descriptive), CONFLICT (shows L0 verdict, never the model's), INCOMPLETE, UNVERIFIED (model verdict not shown), REJECTED (fabricated citation) | pass |
| Kill switch | cancel mid-call ends the lease; epoch bump revokes older capabilities at the worker | pass |

Lease invariant: every `StartLease` is matched by exactly one `EndLease` in every gate and fuzz run.

## Built ahead of C1/C2 (still no kernel change, mock only)

| Piece | What it stops | Evidence | Result |
|---|---|---|---|
| **Hash-chained ledger** (`chain.rs`): HMAC chain + sealed anchor + power-loss recovery | edited, removed, reordered, truncated or rewritten history; torn writes | `c1_prep.rs`: every byte edit caught; removed / swapped entries; tail cut caught only via the anchor; history rewritten with the real key caught by the anchor; roll-forward of one unanchored entry; torn tail discarded; tampering before the anchor reported, never repaired; a real job's ledger verifies | pass |
| **Owner pairing** (`pairing.rs`): commit-then-reveal, six-digit comparison, owner-signed record with revision and expiry | a LAN attacker substituting its worker key; a compromised harness pairing a worker; replaying an old pairing to undo a revocation | MITM key/late-nonce fail the commitment; codes spread uniformly; forged and wrong-purpose owner signatures refused; stale revision refused; P2 refused; lapsed pairing stops signing | pass |
| **Signed epoch announcement** (kill switch, part 2) | a captured but unused capability surviving the kill switch | announcement revokes an outstanding epoch-1 capability at the worker; forged / other-device announcements refused; epoch never lowered | pass |
| **Sealed state** (`durable.rs`): delegation counter and revocation epoch on a block device, ADR 0069 record scheme (two alternating sectors, newest valid wins, write + read-back before use) | a counter reused after power loss (replay); a kill switch undone by a reboot (the epoch was in RAM in C0) | `c1.rs`: drift gate against the kernel's `g19ctr.rs`; 324 crash points (every write, 9 torn lengths): no counter handed out twice, no confirmed epoch lost; signer on a crashing disk: counters strictly increase over 10 boots; epoch survives reboot and the worker refuses the old capability as `Revoked`; unreadable store signs nothing. Kernel side: `KERNEL_REQUESTS.md` KR-3 | pass |
| **SLO admission quotes** (Select-N style; heqk is the upper-level scheduler) | sending data to a worker that cannot meet the time targets; forged or replayed quotes | data-free fixed-size quote request (no evidence or intent bytes); slow worker (NVMe-streaming profile) skipped for the next tier without ever receiving a capability or prompt; nobody meets the SLO → refused with only quote requests sent; wrong nonce or wrong key → REJECTED; a broken promise is recorded (SloMiss code 2) | pass |

Fuzzing now also covers events, quote requests and quotes (1,000,000 decoder inputs) and runs half of the
20,000 end-to-end mutation runs with SLO admission: an altered frame or quote never produced a Verified
outcome.

## C2, host part: the P1 worker on the owner's LAN (no kernel change, mock only)

Two halves, each a sans-IO `no_std` library that builds for `aarch64-unknown-none`. Workers are heqk nodes only.

| Piece | What it stops | Evidence | Result |
|---|---|---|---|
| **Reference worker** (`conductor-worker`): the worker side of HP-EXEC v1. It accepts a call only through the shared `WorkerGate`, makes its replay mark and epoch durable (ADR 0069 record, new `durable::raise`) **before** computing, runs `infer` / `embed` / `classify` through an `Executor` (on a node: the native engine), enforces the output budget itself, and signs results and quotes with a `ResultKey` its kernel holds | a capability executed twice after a power cut; the kill switch forgotten by a rebooted worker; an engine overrunning the budget or its buffer | `c2_worker.rs`: the real worker behind the device harness and verifier gives Verified/Valid; 36 crash points (every write, 9 torn lengths): no capability ever runs twice (a crash can burn one, never repeat it); the epoch survives the worker's reboot and the old capability is refused as `Revoked`; over-budget and lying engines produce an ERROR frame; quotes are signed by the worker key; an unreadable store serves nothing | pass |
| **Compute-segment lease filter** (`lease.rs`): heqk as the segment's only gateway. Passes ARP for the gateway, the control channel, DNS via heqk, and, while a lease is active, only that lease's owner-approved destinations. Every other frame is dropped as evidence, and the first one suspends the worker until the owner resumes it | a compromised, root-owned worker reaching anything it was not leased | `c2_lease.rs`: **31 attack paths** are stopped, each recorded as evidence and suspending the worker. They include direct internet, other LAN hosts, the wrong port or protocol, DNS and DoT bypass, L2 bypass, MAC, IP and ARP spoofing, ICMP tunnels, GRE, IPv6, VLAN and Q-in-Q hops, fragments, IP options, broadcast and mDNS, oversize, truncated and length-lying frames. All 6 honest flows pass. Expiry (2 s linger for TCP tails, no suspension), EndLease, and the kill switch (no linger; an old epoch cannot start a lease) are covered, and inbound traffic passes only as replies from lease destinations. 300,000 mutated frames: every frame that passed is an allowed shape (independent fixed-offset oracle). 14.2 ns per frame on the build host (x86-64, not CM5), worst case | pass |

The metal half of the C2 gate (ADR 0071) needs KR-3 item 5 (the lease filter in the data plane):
- the same red-team frames on the CM5's segment port;
- the 33-row separation matrix unchanged;
- the main-loop impact measured.

**A call in two parts (2026-12-07).** `Worker::handle` waits for the executor, which on the device is a model
running for most of a minute on other cores. `Worker::begin` does everything before the compute (the gate,
the durable replay record; a quote is answered there) and returns a `Pending`; the caller runs the model;
`Worker::finish` does everything after (budgets, frames, the signed FINAL). `handle` is the three together,
so the frames are the same either way, which a test checks byte for byte. One call is pending per node; a
second is `Busy` and keeps its capability; a `finish` that is not the pending call's is refused; a reboot in
between spends the capability and gives no result. Details in `KERNEL_REQUESTS.md`, KR-11.

## Measurements

EL0 binary (`el0-harness`, release, opt-level "s", ed25519-compact at "z"):

| | Bytes |
|---|---|
| `.text` | 90,736 |
| `.rodata` | 8,408 |
| `.data` | 0 |
| `.bss` (whole job state, in place) | 52,408 |
| Worst-case stack from `_start` (static bound: no indirect calls, no register-based sp adjustment) | 10,912 |
| FP/SIMD instructions | 0 (runs on today's softfloat heqk; no R2 needed) |

Findings fixed during measurement:
- **47 KB of `.data`**: niche-encoded `Option`s made the empty harness non-zero, so the compiler stored the
  state in the image (which the kernel embeds; its headroom is about 33 KB). The state is now all-zero by
  construction and lives in `.bss`.
- **Ed25519 verify was 137 KB of 171 KB `.text`** (`double_scalarmult_vartime` unrolls to ~95 KB at "s").
  Building that one crate at "z" cut `.text` to 72 KB; verification gets slower (measure on CM5 in C1).
- **Clock bug**: the harness clock only advanced on ticks, so a deadline could be overrun while frames
  arrived. Every event now carries the time.

Host timing (x86-64, NOT CM5): a two-call job end to end ≈ 0.93 ms including the mock signer and worker;
device-side crypto per call ≈ 0.10 ms (two Ed25519 verifies) + 8 µs (SHA-256 of an 8 KiB request).

## Run

```bash
cd os/conductor && cargo test --release -p conductor-mock
```

```bash
cd os/conductor && FUZZ_ITERS=2000000 cargo test --release -p conductor-mock --test fuzz
```

```bash
cd os/conductor && cargo clippy -p conductor-core --features signer
```

```bash
cd os/conductor && cargo run --release -p conductor-mock --bin measure
```

```bash
cd os/conductor/el0-harness && cargo build --release
```

Fidelity against llama.cpp on the same GGUF (on the Neuro Mac, where the models are): see `FIDELITY.md`.

```bash
cd os/conductor && cargo run --release -p tok-build --bin fidelity -- --dir DIR --model FILE.gguf --set CASES.jsonl --url http://127.0.0.1:8080 --free-run
```

## Not in C0 (next)

- **C1** (HomePods): lift `signer.rs` and `chain.rs` into EL1 with purpose-separated keys (delegation,
  cache salt, ledger) derived from the sealed root; persist the counter and the ledger anchor in the sealed
  store (the record layer is built and power-loss tested: `durable.rs`, KR-3); broadcast epoch announcements; wire `el0-harness` behind a feature; assign its
  address range; time Ed25519 verify at opt-level "z" on CM5.
- **Remote workers**: only as heqk-native nodes (heqk on the worker machine), after ADR 0068 and the
  kernel requests. No Linux-hosted worker. The worker side is built (`conductor-worker`, C2 host part), and its
  compute is bound to the engine (`conductor-p0`). The
  node still needs its own EL0 wiring, its block device and its key held by its kernel.
- Third-party applications (containers / microVMs on a companion host) are outside C0 and need their own
  ADR.

## Next engine item (alignment with `origin/main` @ `cbbf56f`)

**Update (Neuro's answers, `cbbf56f`):** the explainer is now two models. **ftFg** handles triage: one shot, no
tools. **ftL** handles investigation: one tool call or none per turn (doc 43 PASS). Both are Qwen3-1.7B LoRA
fine-tunes. Guards A, E and G run on the device, and **rule T is dropped** (doc 40 failed). Guard G is built
(below). The engine's tool loop is needed for ftL only.

Doc 42 failed ftKg, so **ftFg stays the explainer**: one shot, no tools. Neuro validated it with **evidence-closed
decoding**: a per-request JSON schema whose `evidence` and `entities` enums are exactly the fact ids and aliases
in the context, compiled by llama-server into a grammar. Temperature is 0 and reasoning is off. To claim fidelity
with that configuration, the engine needs the same constraint: a fixed-shape schema automaton that masks logits
before the argmax, integer only, with no regex engine. Built: the next section. Details and the questions of
that time are in `NEURO_ALIGNMENT.md`.

## Evidence-closed decoding, from one contract

**One source of truth.** `neuro-contract` (`no_std`, no allocation, no float) is the only place on the device
side that defines the explainer's answer. It mirrors Neuro's `tools/neuro-research/eval/run_eval.py`:
- the enums, bounds and key order;
- the system prompts (en, ro) and the user framing;
- the rule that takes fact ids and aliases from the context;
- the closed-mode schema text, byte for byte as Python's `json.dumps` prints it;
- the Qwen3 ChatML wrapping with reasoning off;
- **one byte automaton** for the answer language. It mirrors what llama.cpp's grammar for that schema
  accepts, including its whitespace rule and integers without leading zeros. Inside a string it is stricter
  than that grammar since 2026-12-07: it writes only what the device's reader accepts (well-formed UTF-8, no
  control character but an escaped newline, no bidirectional mark, no surrogate escape). See "The decoder
  writes only what the reader accepts" below.

The same automaton masks tokens in the engine (`neuro-lm::decode`) and parses replies in Conductor's verifier.

**The decoder writes only what the reader accepts (2026-12-07).** The harness reads a finished answer with
`conductor_core::json::parse` and ends the job as REJECTED if the summary is not inert text
(`job::inert_text`). The automaton used to take, as llama.cpp's grammar does, any byte after a UTF-8 lead
byte, the escapes for tab, carriage return, backspace and form feed, and any four hex digits after a
backslash and `u`. So a model could be led by its own decoder into an answer the device then threw away,
after the whole job had been paid for. It was found in the kernel's `[P-join]` gate: the seeded test model,
whose tokens are single bytes, wrote bytes that are not UTF-8 and the job ended rejected (schema).
- `neuro_contract::inert_cp` is now the one definition of an allowed character, used by the automaton and by
  `inert_text`.
- The automaton refuses, at the first byte that decides it, everything the reader refuses. Each refusal
  leaves another byte allowed, so the decoder always has a token.
- An answer that was well-formed before is decoded exactly as before: the explainer's reference answer on
  the build host is byte-identical (same SHA-256 as the stored one).
- Tests: `conductor-mock/tests/closed_answer_reads.rs` walks the automaton with random bytes 4,000 times and
  reads every finished answer; `p0_worker.rs` runs the kernel's sample job with the gate's seeded models.
- Measured size of the gap: Neuro scanned its logs for the characters this refuses and found none in
  24,539 explainer summaries and 225 from the investigation model (llama-server runs, answers that parsed).
  The fix guards a case that has not been seen, at no cost to answers that were well-formed.
- The investigation answer's automaton (`inv::ToolMachine`) is wider than the device's reader on purpose
  (its header says how) and stays so. Closing the entity to the context's aliases would not be a free fix:
  it turns "names something that is not in the context" into a call on some alias. Its cost as it is: 2 of
  313 tool calls in five of Neuro's runs named an entity that is no alias (0.6 %), both read tools, and such
  a job ends `stop: rejected`. Neuro agrees to leave it; two calls in one answer could not be counted from
  those logs.
Conductor's own invented answer shape (`{"answer":{"cites":["ev:N"],…}}`) is gone, and the harness now builds
Neuro's prompt from the contract.

**Drift gate.** `neuro-contract/tests/drift.rs` reads `run_eval.py` as text and fails on any difference in
the 3 enums, the 2 system prompts or 17 exact source fragments: the id regexes, the schema bounds, the framing
and the `json_schema` call. Changing `maxLength` 600 → 500 in Neuro's file made it fail, naming the line.

**Exact speed-ups.**
- **One batched forward pass** (`Model::forward`) serves the one-token step, prompt prefill in batches, and
  speculative verification. Matrices are read in 4-row groups, and each group computes every column while it
  is in cache, so weights come from memory once per batch. Each column runs the same integer code as a
  single token.
- **Head pruning.** Outside free text, only the head rows of tokens the grammar allows are computed. On those
  rows the result is identical to the full head.
- **Verified speculation.** Drafts come from text the grammar forces (key names, the rest of an enum or id)
  and from n-gram lookup in the prompt and answer so far. A draft is kept only if it is the masked greedy
  choice, so the output equals sequential decoding.

| Gate | Result |
|---|---|
| Id rule equals a regex reference on 50,000 random contexts; gathering ids line by line equals the joined context on 20,000 | pass |
| Schema text equals Python's `json.dumps`, byte for byte | pass |
| Automaton accepts valid answers (compact, spaced, escapes, multi-byte, 600-character limit exact) and refuses fabricated ids, reordered or duplicate or extra keys, out-of-enum values, confidence 101 or `07`, a 9th list item, raw tabs, bad escapes, whitespace beyond the rule, trailing text | pass |
| Drift gate against `run_eval.py`, and it fails on a deliberate change | pass |
| Batched forward == one-token steps, every logit, batches 3/8/16, GGUF and packed (host); packed NEON, 4 per pass, 32 positions (bare-metal A76) | pass |
| Pruned head == full head on its rows | pass |
| 12 runs on random models (both layouts): plain, pruned, speculative and both give **identical tokens**; every answer parses under the contract | pass |
| Conductor on the contract: all 28 C0 gate tests, C1-prep, fuzz, quotes, Runtime Proof 001. A fabricated id cannot be written; a card that injects its own `F9 …` line is caught by the verifier; a bidi override hidden as `‮` is refused after unescaping | pass |
| EL0 harness: `.text` 82,716 B (+7.9 KB for the contract and Neuro's prompt text), `.bss` 52,392 B, **stack bound 10,912 B** (was 13,280), 0 FP/SIMD. `stack_bound` now also recognises half-word and byte jump tables | pass |
| **Guard G and grounding (Neuro's answers, 2026-11-24).** `neuro_contract::grounding` mirrors `guard_ground.py` and `grounding.py`: 1,518 vectors from Neuro's own functions match exactly. The ATT&CK 20.1 table (867 ids, 3.5 KB) has a drift gate against `attack-ids.json`. The harness runs G on the decoded summary before the verifier, against the cards and the earlier tool results, and records every edit in the ledger (`GroundingEdit`). The verifier applies Neuro's severities: an invented technique or an unreturned CVE → REJECTED; a service without its port on the cards → UNVERIFIED, and L0's verdict stands. Harness cost: `.text` +8.0 KB, `.rodata` +4.1 KB (90,736 / 8,408 B); stack bound unchanged | pass |
| **Evidence cards (Neuro's `semantic_compression.py`).** `neuro_contract::cards::build_context` turns a window's flows and detections into the context text: fan-out, periodic, volume and reset flags, novelty against the baseline, detection notes, ranking, entity aliases, the budget fill and the `REST` line. No float and no allocation: the caller's flows are sorted in place and the working memory is the caller's. Python's two float results that real traffic meets are reproduced exactly in integers (the mean gap, and the `out=…GB` rounding). Follows Neuro's d65431e5c: the 2-3 port match is `min(ports)`, one `REST` line when one card is dropped, the 5 s floor on the mean rounded to ms. 120 committed windows from Neuro's own functions match byte for byte, as do 6,400 more generated windows and Neuro's 22 windows of the E2E fixture (run locally; that file has real addresses). A drift gate reads 48 fragments of Neuro's two sources. Since 2026-11-28 it takes every event kind (`build_window`): DNS groups and behaviour records too, equal on Neuro's 64 synthetic contexts, 104 committed contexts and 6,000 more generated windows; entropy is computed in fixed point, with no float | pass |
| **Guards A and E (Neuro docs 24 and 25).** `neuro_contract::guard` mirrors `guard.py` and the template sentence of `run_eval.py`'s `template_backend`: 718 committed vectors from Neuro's own functions match exactly, and so do 15,018 more generated cases and the contexts of the spent sets dev v8 and blind v7 (run on the Neuro host, not committed). A drift gate reads `guard.py`, `semantic_compression.py` and `run_eval.py`. In the harness, guard A replaces every quoted value on a card or in a tool result by its description before a provider sees it, and the schema ids come from that shown context, as in `run_eval.py`. Guard E replaces an answer's prose that repeats 8 or more characters of a quoted value, of a card or of a tool result as received, by the template sentence and records it in the ledger (`EchoFallback`), before guard G. Cost: the harness keeps the cards as written and the tool results as received next to the prompt, two more `MAX_PROMPT` buffers (16,400 B of `.bss` by their size). The EL0 harness's `.text`, `.bss` and stack bound were **not** re-measured: no bare-metal toolchain on the host this was built on | pass (host) |
| **The investigation turn (Neuro's `inv_contract.json`, adapter ftM).** `neuro_contract::inv` writes the request as llama-server renders it (`--jinja --reasoning off`): Neuro's system prompt, the five tools in the model's own template, the user framing. A drift gate reads `tools/neuro-research/inv_contract.json`. On Neuro's 3 test vectors the prompt bytes equal llama-server's rendering, and with ftM's GGUF (`QWEN3_INV_GGUF`, run on the Neuro host) all 2,137 token ids equal llama-server's. `parse_answer` is the device's strict reading of the answer: free text, or ONE call of one of the five tools with exactly its typed arguments and an entity alias from the context; 22 malformed or out-of-scope calls are refused. **Not built:** constrained decoding of the tool call in the engine, the harness wiring of these tools, and the ftM fidelity run | pass (host) |
| **Decoding the investigation answer (Neuro's `inv_contract_gen.json`).** `neuro_contract::inv::ToolMachine` is llama-server's lazy tool-call grammar as a byte automaton (6 bytes of state): free text until the generated text contains `<tool_call>` and a newline, then the grammar the server derives from the five tools. The test reads the GBNF text the server reports and interprets it with an independent matcher: 1,500 random answers are accepted by both, and 18,000 one-byte changes get the same verdict from both. `neuro_lm::decode::generate_tool` decodes under it. With ftM's GGUF (`QWEN3_INV_GGUF`, run on the Neuro host) against llama.cpp b12477's CPU backend on Neuro's 3 vectors: raw top-1 and the constrained choice are equal on all 57 teacher-forced steps (no near-ties; top-2 margin error mean 0.048, max 0.191 nats), and the engine's own decoding gives the same token ids in all three. Three synthetic vectors, not an evaluation. **Not built:** head pruning and speculation for this path, the harness wiring of the five tools, the run on the spent investigation sets | pass (host) |
| **The investigation turn in the harness.** A job granted any of Neuro's five tools (bits 2 to 6 of the job's tool byte; never mixed with Conductor's own two) is an investigation job. The prompt is `neuro_contract::inv`'s, with nothing added, and always offers all five tools, as measured; the grant acts on the call. `inv::parse_answer` reads the answer and `tools::authorize_inv` authorizes it again on its own. A read tool becomes `Action::RunTool(ToolCall::Investigate)`; the device's one-line result joins the context as Neuro's `RESULT <tool> <alias>: <text>` line, after guard A, for the next call. `propose_policy_change` becomes `Action::Propose` and ends the job: nothing is applied. It stops a model (or an injection through it) running a tool the job was not granted, naming a device it was not shown, or changing a policy, and a tool result forging a card. `conductor-mock/tests/investigate.rs`, 14 tests: the prompt equals Neuro's; an ungranted call is refused and recorded; 13 malformed or out-of-contract calls are rejected and none is acted on; a proposal never reaches the tool executor; a result with a line break, a bidi override or no text aborts the job; a result of a class the provider may not see stays on the device; the step budget ends a chain; the `RESULT` line is checked against one of Neuro's vectors; the host ABI carries the alias | pass |
| **Typed tool results and the stop rule (Neuro doc 53 R13, doc 56; the operator's decision of 2026-11-29).** A read tool returns, beside its sentence, what the sentence means for the alert: `supports`, `clears` or `none` (`tools::Finding`). The tool says it; a model or a worker never does. `clears` is a specific benign explanation (the vendor's own cloud, a known update host, the owner's own job); "not listed" and "nothing found" are `none`, and so is any value this build does not know and any result sent without a finding. **As first built, a result typed `clears` ended the investigation there** (`Investigation::Cleared`); since 2026-12-07 (#2128) it ends it only when with that result every card of the job is explained and nothing supports the alert (the rule scoped by sign, section above). On a stop: no further model call, no model sees the result, no model text is shown; the earlier verdict stands and the owner is shown the clearing tool's sentence (`Harness::cleared_by`). The model is the one that runs today and its prompt is unchanged: the finding is not written into the `RESULT` line, because the model was not trained on it. Doc 56's second model is not part of this. Host ABI: event 11 `ToolOutcome class finding len data`; event 7 stays and means no finding. `investigate.rs`, 8 tests: a clearing result that explains the job's one card stops after one model call and no prompt holds it; only `clears` stops, four other finding bytes and an untyped result go on; a clear after a supporting result does not stop; with two cards the stop waits until both are explained (`StoppedCleared` code is always 0); a clearing result of a class that must stay on the device still stops and is sent nowhere; a result that is not one inert line is a failed tool whatever its finding | pass |
| **The sequence of an investigation (`Harness::sequence`, `Harness::write_sequence`).** One entry per model call, in order: which tool on which alias, what the answer was taken as, what the tool said its result means, and why the job went on or stopped. Eight bytes per step (`Step::encode`) and one text line per step in fixed words, for example `call 2 after-result: query_flows H1 -> ran -> finding clears -> stop: cleared by the tool`. It holds tool names and aliases only: no address, prompt, answer or result text. `after-result` marks the calls whose prompt already held a `RESULT` line, which are the calls doc 56 would give to its second model. The sealed ledger carries the same facts as codes: `ToolRun` (tool bit, finding in the high byte, result hash), `StoppedCleared`, `Investigated`. Tested for every way a turn ends: nothing asked, invalid answer, call not permitted, proposal staged, tool failed, result kept on the device, step budget, cleared | pass |
| **Cards built in the harness (operator decision 2026-11-28, Neuro doc 53 R12).** `conductor_core::window` decodes a window of events from the kernel (string table, flows, DNS queries, detections, behaviour records, baseline) and builds the context with `neuro_contract::cards`, in caller-provided memory. A job carries that context in place of cards; its shape is checked at load (fact lines in order, at most one closing `REST` line, nothing else). The provider is shown exactly it after guard A, with `RESULT` lines before `REST` in an investigation. `conductor-mock/tests/window.rs`: 86 vector windows through the wire format give Neuro's context byte for byte (104 contexts); 40 go on through the harness to the worker unchanged; answers are closed over the context; a window with no fact card is not sent; 14 malformed contexts and truncated, oversized or forged windows are refused | pass |

Random models repeat characters, which flatters n-gram drafts (0.49 passes per token there). The real-model
numbers are below.

**On the real Qwen3-1.7B** (`qwen3-closed`; public Q8_0 GGUF, packed; a synthetic context written for this
check, not a Neuro set). The 514-token prompt is built only from the contract; its closed enums are F1–F4 and
H1, R1, R2.

| | Plain | Pruning + speculation |
|---|---|---|
| Output | 122 tokens | **identical, token for token** |
| Forward passes after the prompt | 121 (0.99 per token) | **92 (0.75 per token)** |
| Pruned passes | none | 27, averaging **74 of 151,936** head rows |
| Drafts accepted | none | 29 of 70 |
| Prompt | 65 batched passes for 514 tokens (8 per pass) | same |
| Host time (x86, scalar, 1 thread) | 364 s | 378 s |

The answer is valid under the contract: verdict `suspicious`, confidence 75, evidence `F3, F1, F4`, entities
`H1, R1, R2`. Its wording is the public base model's and says nothing about ftFg.

**What these numbers mean.**
- **Device:** decode is bound by memory bandwidth, so what counts is how often the weights are read. The
  speed-ups cut the passes by 24 %. The pruned passes also skip about 18 % of their bytes (the output head),
  so weight traffic per generated token falls by about 28 %. That is an estimate from pass counts; the real
  figure needs a CM5.
- **Prompt:** 514 tokens cost 65 passes over the weights instead of 514.
- **Host:** this machine is compute-bound, so a batch costs as much as its tokens, and rejected drafts are
  extra work. That is why the sped-up run is 4 % slower here.
- **Not a win everywhere:** on a compute-bound target, speculation should be turned off (`draft_max = 0`).
  Pruning helps either way.
