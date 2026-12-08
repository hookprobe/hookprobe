<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0075 — File serving on heqk: a home NAS on one SSD, with no Linux underneath

**Status:** **Proposed (2026-12-08).** Written by the Conductor session at the operator's request ("make heqk run
llm and nas without posix linux python but with rust or c from scratch, simple yet more efficient"). Nothing in it
is decided. Most of the work it describes is in `os/kernel`, which is HomePods'; this record asks for their review
and for the operator's decisions listed at the end. No code exists for any part of it.

## Context

**What is asked.** One box that is router, access point, security device, on-device model host and the home's file
server: a single SSD, no RAID, Macs, Windows PCs and phones as clients, and no Linux, POSIX layer or Python
anywhere in it. Until now the only statement of this in the repository was one paragraph in
`os/conductor/EXTERNAL_REVIEW.md`. No decision record or design covers file serving.

**What the research says** (`docs/research/heqk-nas-research-2026-12-08.md`; every outside claim there has a source):

- **Nobody has published this system.** Every layer has precedent in Rust (NVMe drivers, filesystems, TCP stacks),
  but no project has joined them into a file server on a from-scratch kernel, and no SMB server exists for a
  `no_std` or bare-metal target. Outside Linux, Windows and the BSDs, complete file servers exist only in C (QNX
  serves NFS).
- **The protocol is fixed by the clients.** SMB 3 is the only protocol that Finder, Explorer and the iPhone's Files
  app speak with nothing installed, and Time Machine is moving to SMB only. Stock Android has no client that the
  research could find.
- **The exploited record of consumer NAS devices is not memory corruption.** Of the 20 NAS-vendor entries in CISA's
  catalogue of exploited vulnerabilities (version 2026.12.07), nine are command injection and the rest are path
  traversal, missing authentication, hard-coded credentials and similar; eleven are tied to ransomware. A system
  with no shell, no interpreter and no add-on applications removes the first family by construction. It does not
  remove mistakes in its own authentication or path handling.
- **Consumer SSDs cannot be trusted on power loss.** In published tests most drives misbehaved under power faults,
  and in a small 2022 test two of four consumer NVMe drives lost data they had acknowledged as flushed.
- **The network port is the limit, not the disk or the cipher.** Under Linux a Pi 5 serves about 110 to 120 MB/s over
  1 GbE and N100 boxes about 250 MB/s over 2.5 GbE. One NVMe drive and hardware AES each have several times that.
- **Inference owns the memory bus.** Token generation is bound by memory bandwidth on these boards (measured here:
  about 85 % of the CM5's plain read rate on three cores, `os/conductor/README.md`). No published work measures a
  language model next to file serving on any of them.

**What heqk has today** (read-only survey of main at `dad19d37`, summarised in the research file's section on the
starting point):

| Layer | Today | Missing for a NAS |
|---|---|---|
| Disk | eMMC on the CM5 (reads about 41 to 44 MiB/s; single-block writes into guarded regions). NVMe: read-only, polled, QEMU only | A writable NVMe driver; a PCIe root complex on any metal board; flush, queueing, clean shutdown, health log. No SATA, no USB storage |
| Partitioning | MBR only (the guard refuses GPT) | GPT for a drive of 2 TB and more |
| Filesystem | None. A fixed-region data volume, a record ring, a signed artifact store, a read-only FAT locator | Directories, large files, anything general |
| Network | smoltcp in the kernel; Mission Control on ports 80 and 443; 2 KiB receive buffers, 16 + 8 static slots | A path for many connections and bulk transfer; port 445; mDNS |
| Server hosting | Isolated EL0 servers, each command one bounded excursion; signed workload packages (ADR 0074) | A way for an EL0 server to own sockets and blocks: today it has neither |
| Cryptography | AES-128 with CMAC (hand-written), SHA-256, HMAC, ChaCha20-Poly1305 | MD4 and HMAC-MD5 (NTLMv2), SHA-512 in use, AES-GCM and AES-CCM, hardware AES |
| Memory | On the 4 GiB CM5 two models and the arena take 2,678 of 3,072 MiB | About 394 MiB is left there |

## Decision

### D1 — What the product is, and is not

A file server for one household on **one SSD, with no redundancy**, on the same device as the rest of HookProbe OS,
standalone by default (no account, no cloud). It is a module on the one system, capability-gated: a board without a
suitable disk does not show it.

It is not a backup. One disk is one copy, and the device says so in plain words wherever it shows the share
(Mission Control, and at first set-up). It offers the owner a second copy by export to another machine or drive
(D7), never the impression of safety.

Out of scope here: RAID and multi-disk volumes; domain membership and Kerberos; SMB1 in any form; add-on
applications; remote access from outside the home (that is the access edge's, with its own decisions).

### D2 — The protocol: SMB 3.1.1, a small subset, signing always, no guest

| | In the first server | Not in the first server |
|---|---|---|
| Dialects | 3.1.1 (3.0 and 3.0.2 if a client needs them) | SMB1 never; 2.0.2 |
| Sign-in | Local users with NTLMv2 carried in SPNEGO | Guest, NTLMv1, Kerberos, domains |
| Integrity | Signing required on every session; pre-authentication integrity (SHA-512) | Compression |
| Commands | 18 of the 19: negotiate, session setup, logoff, tree connect and disconnect, create, close, flush, read, write, query directory, query info, set info, echo, cancel, lock, oplock break, one IOCTL | Change notify (windows do not refresh by themselves at first) |
| Later, in order | Time Machine (leases v2, durable handles v2, Apple's create context, a full-sync flush); AES-GCM encryption with AES-GMAC signing | Multichannel, persistent handles, RDMA, QUIC, DFS |

- **Why this subset:** it is roughly what two shipping servers started with (the Linux kernel's own server ships
  without change notify), and Windows 11 24H2 Pro refuses unsigned servers and guest sign-in.
- **Android:** a page in Mission Control to upload and download over HTTPS, since no built-in SMB client was found.
- **A known expiry:** Microsoft has said NTLM will be off by default at a date it has not published, and whether a
  non-Windows standalone server can use its replacement is unknown. This is tracked as a risk, not solved here.

### D3 — Where it runs: an isolated server, never in the kernel

The SMB server is an EL0 server in its own address space, admitted as a signed workload (ADR 0074). The reason is
the record of the one comparable kernel server: repeated flaws reachable before sign-in, through 2026. Rust removes
the memory-safety part of that; isolation bounds the rest (logic errors, races, resource exhaustion).

This needs two things the kernel does not have, which are HomePods' to design:
- **sockets for an EL0 server** (a ring or page interface to the kernel's TCP, with buffers sized for bulk transfer),
- **blocks or files for an EL0 server**, through one narrow trait.

The filesystem (D4) may run in the same server, in a second one, or in the kernel behind that trait. That choice is
HomePods' and is left open here on purpose; the library form of D4 fits all three.

### D4 — The on-disk format: purpose-built, copy-on-write, one commit point

- Never overwrite live metadata; a change becomes live with **one small checksummed write** of a new root.
- **Checksums in the parent's pointer** for data and metadata, so a block is verified against something stored
  elsewhere.
- **All metadata stored twice.** On one disk, checksums always detect; only what is stored twice can be repaired.
- **A ring of recent roots**, and freed blocks are neither reused nor discarded (TRIM) until several commits later,
  so a drive that loses its last writes still leaves a consistent older state.
- A sync request is an early commit. There is no separate fast path for it.
- GPT partitioning for the data disk; the system's own MBR volumes are unchanged.

**It is a library crate** over a block trait, building for the device and for an ordinary computer. From the one
code base come the crash-test harness (D6) and a **read-only recovery tool for Mac, Windows and Linux**, so a disk
pulled from a dead device can be read.

Rejected: exFAT (readable everywhere, but no journal and almost no checksums) and ext4 (not readable natively on a
Mac or on Windows) as the primary format. Reuse is not ruled out: RedoxFS (MIT, about 11,700 lines, copy-on-write
with checksums) gets a time-boxed trial against the same harness before anything is written from scratch.

### D5 — Boards and memory

- **The 4 GiB CM5 is not a NAS board.** With both models resident about 394 MiB is left, and its only disk is eMMC.
- **First target: the N100** (x86-64; many PCIe lanes, 2.5 GbE, the most memory). It depends on ADR 0068's metal
  step (network, NVMe, TPM), which is not done.
- **Second: the RK3588 board of the hardware programme** (ADR 0064), which needs its PCIe root complex and NVMe.
  Note for that programme: the NanoPi M5 (RK3576) has two 1 GbE ports and no 2.5 GbE port.
- A board gets the capability only with a disk on NVMe (or SATA, if a driver is ever written) and a stated memory
  budget for the block cache beside the models.

### D6 — How it is proven before it holds anyone's files

| Gate | What it shows |
|---|---|
| Crash harness (host) | Every sequence of up to three filesystem operations survives a crash at every write boundary. The research found 24 of 26 known crash bugs need three or fewer operations, which makes this exhaustive test practical |
| Drive qualification | A cut-power loop on each SSD model and firmware the product names; a drive that loses acknowledged data is not on the list |
| Protocol conformance | The public SMB test suites pass against the server; fuzzing of everything reachable before sign-in from the first day |
| Real clients | Current Windows 11 Pro, macOS, iOS connect, copy, rename and delete; later a Time Machine backup completes and restores after a pulled plug |
| Coexistence | Tokens per second and transfer rate, each alone and both together, with the tail latency of the packet path. Nobody has published this measurement; it decides D8 |
| Throughput | Bulk transfer at the wire limit of the board's port, signed |

### D7 — What the owner is told and offered

- One status page: free space, the drive's health counters (NVMe log: critical warning, media errors, spare,
  percentage used, unsafe shutdowns), the last scrub and what it found.
- **"One disk is not a backup"**, stated where the share is created and on that page.
- Export of a second copy to another machine over the network first; to an external drive only if USB storage is
  ever built (no driver exists, and exFAT's licensing for a non-Linux product is a legal question, see below).
- Snapshots with a retention lock (protection against ransomware on a client and against deletion) are wanted and
  are designed into the format's extent records from the first version; their first release is not promised here.

### D8 — Sharing the machine with the model

File serving and token generation both want the memory bus. Until the coexistence gate of D6 has numbers, the rule
is the simple one: **an explanation the owner asked for goes first; a bulk transfer is slowed while it runs**, and a
background job (scrub, an investigation nobody is waiting for) yields to file serving. The job dispatcher that the
kernel is building for the Conductor is the place for this rule; this record asks that its budget be able to name
file serving as a second consumer, nothing more.

### D9 — Order of work

| Step | Work | Whose |
|---|---|---|
| 0 | This record reviewed; boards named; the two legal questions put to counsel | operator, HomePods |
| 1 | The two measurements: coexistence on a bench board; the TCP stack's bulk rate on real 1 and 2.5 GbE | HomePods' bench, Conductor's engine |
| 2 | The filesystem crate and its crash harness on a host; the RedoxFS trial | Conductor (a library, as the engine was) |
| 3 | SMB core as a library against a memory-backed store, fuzzed, tested with real clients from a host | Conductor, in parallel with 2 |
| 4 | NVMe writes, flush, GPT, clean shutdown under QEMU, then on the first metal board; the power-cut rig | HomePods |
| 5 | Sockets and blocks for an EL0 server; port 445; mDNS | HomePods |
| 6 | The server on the device; then Time Machine; then encryption; then scrub, health page, export, the Android page | both |

Steps 2 and 3 need nothing from the kernel and can start when this record is accepted in principle.

### D10 — Not in this ADR

Multi-disk volumes; NFS, WebDAV or SFTP (NFS is the easier protocol and would serve Linux clients, but no Mac,
Windows or phone user gets a share from it without set-up); cloud sync; media serving; per-file encryption at rest
(the sealed-storage keys are synthetic until the hardware root exists).

## Decisions (operator)

1. **Is this the product?** One SSD, no RAID, SMB for Mac, Windows and iPhone, a browser page for Android, as
   D1 and D2 describe.
2. **The first board:** the N100, then the RK3588 board (D5).
3. **Readability of a pulled disk:** a purpose-built format with a recovery tool for ordinary computers (D4), or a
   format other systems read natively at the cost of weaker protection.
4. **The two legal questions**, which no engineer here can answer: patent coverage for a from-scratch SMB server
   under Microsoft's open specifications, and for exFAT on a non-Linux product.
5. **May the Conductor start steps 2 and 3** (the two libraries, on a host) before the kernel steps are scheduled?

## Consequences

- If accepted, heqk gains its first general filesystem and its first server that is not Mission Control. Both are
  new attack surface and new places where a defect loses data; D3 and D6 are the price of admission, not options.
- The kernel takes on a writable NVMe path on metal, GPT, a bulk network path and an interface for isolated servers.
  None of that is scheduled, and it competes with the gaps HomePods is closing now.
- The effort cannot be estimated from evidence: the research found no line count or staffing figure for any
  comparable server. The two libraries are the cheapest way to find out.
- Fifteen claims in the research could not be sourced and are listed there with how to settle each; several are
  measurements this project would be the first to publish.
- If rejected or deferred, nothing changes: no code depends on this record.
