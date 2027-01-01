<!-- SPDX-License-Identifier: LicenseRef-HookProbe-HRL-1.0 -->
# ADR 0097 — The root secret of a cloud machine lives on its own disk

**Status:** 🟡 **Proposed 2026-12-29.** The operator decided the place of the secret (D1) and the way of the first certificate (D5) the same day. The rest is the
kernel session's proposal. Built the same night and tested in QEMU (below); not yet run on a real A1.
**Amended 2027-01-01** (A1, operator): what a machine has to keep lies on a second disk. Not built yet. Until it is, D2 describes what the code does.
**Extends:** [0051](0051-mission-control-https.md) D3 (the TLS key comes from the device's root secret and is never stored) and
[0068](0068-heqk-x86-64-port-boot-trust-entropy-isolation.md) D3 (a cloud machine without a vTPM). **Keeps:** no account and no cloud service is needed.

## Context

Every key of a device comes from one root secret. On a CM5 it comes from the chip. A cloud machine such as the Oracle A1 has no such chip: no vTPM, and Secure Boot is
off (measured, `os/kernel/tools/oci-a1/README.md`). Without a root secret heqk refuses HTTPS there, because the only other key would be one that everybody knows.

Since 2026-12-29 heqk reads, writes and flushes the disk of a real A1: 30 starts, each found what the one before had written.

Three places were compared:

| Place | For | Against |
|---|---|---|
| **The machine's own disk** | works without an account, on every cloud and at every start | a copy of the disk is a copy of the key |
| The cloud's key service | a copy of the disk alone is not enough | needs the service to start, and code for each cloud |
| Typed in at each start | nothing secret on the disk | after every restart the machine waits for a person |

## Decision

### D1. On its own disk, drawn at the first start

32 bytes from the hypervisor's random numbers (`arch_aarch64::smccc`, the TRNG of Arm DEN0098), never from a clock or a counter. If the
hypervisor gives none, there is no secret and no HTTPS. **The secret is never part of an image.** The build of an image fails if the place is not empty.

### D2. A partition of its own, two copies

- A small partition of 1 MiB with a type of its own, behind the boot partition. The kernel opens this one for writing and no other. The boot partition stays read only.
- Two copies in different 4 KiB blocks, each with a version and a checksum. The kernel writes the first, flushes and reads it back, then the second.
  Only after that is the secret used, so a power cut never leaves a key that was already shown to somebody and is then gone.
- **Drawn only if both copies are empty,** which means all zero. One good copy repairs the other. If neither is good and the place is not empty, the kernel says so and
  HTTPS stays off. It never draws a new secret over a damaged one: a disk error must not change the machine's identity without a word.
- **One exception: the first copy is damaged and the second is still all zero.** Then the power went during the very first write. The secret was never used, because both
  copies are written before the first use, so a new one is drawn (software factory, #3299).
- **The disk is laid out once, for everything that is planned:** boot, secret, programs with their data (the website), and records. heqk never writes partition tables, and an
  image with a new layout replaces the disk and the secret with it. Partitions that nothing uses yet cost little: an empty 8 GiB disk with four of them is a 512 KiB file
  (measured by the software factory). The sizes are fixed together with the Conductor, who stores the records.

### D3. What it is used for

The same derivation as on a CM5, with a label of its own, so that no key of a cloud machine can equal one of a device. **It is a software key,** and Mission Control and
the list of cryptography say so (0068: never "hardware-rooted").

### D4. A copy of the disk is a copy of the key

This holds for backups, clones and images made from a machine that has started. Whoever can read the disk can pretend to be this machine. Then:

1. stop using the certificate and have it withdrawn by whoever signed it;
2. empty the partition while the machine is stopped, so that the next start draws a new secret;
3. ask for a new certificate.

**An image for others is made only from a build, never from a machine that has started.**

### D5. The certificate stands beside the secret

`certreq::request` makes the request with the key; the owner has it signed and gives the certificate back; `certreq::accept` refuses one that was made for another
key. The certificate is kept in the same partition, since the boot partition is never written. `MCTLS.CRT` on the boot partition is still read, for a
machine that is prepared from outside. If both fit the key, the one in the partition wins, because it is the newer way.

**The first certificate comes in over the serial console.** The kernel prints the request there, and the owner pastes the certificate there. Only somebody with rights
in the cloud account reaches that console, nothing of it crosses the network, and nobody has to sign in before HTTPS exists. Later ones go through Mission Control.

After the paste the kernel prints the SHA-256 of the certificate it took, and the owner compares it: `accept` checks the key, not the signer's signature, so one wrong
character in that part would otherwise show only in the browser. The port has no flow control; whether a paste of 1.5 to 5 KB arrives whole at Oracle is not tried yet.

This is a narrow exception to [0059](0059-secure-configuration-management.md), which compiles serial input out of production images. It holds for `cloud` builds only.
The port takes two things: the line `certificate <name> [<name> ...]`, which prints a request, and a certificate for the key of this machine, which `certreq::accept` checks.
Both are worked on in the isolated HTTPS process, not in the kernel. It is no shell and changes no setting. On a CM5 and every other
device serial input stays out of the image.

## Consequences

- One machine has one disk with its own secret (from A1 on: one data disk). Two machines never share a disk.
- Replacing the boot disk with a new image loses the secret. An update that keeps it needs two boot slots on a cloud machine, as on a CM5; that is not in this record.
  **Changed by A1:** the secret is no longer on that disk.
- The disk (`tools/oci-a1/mkdisk.sh`): boot 256 MiB, secret 1 MiB, programs 2 GiB, records 8 GiB (Conductor, #1815). An empty disk is an image file of 5.5 MB with the loader in it.
- `efiboot` names the partition it started from, so that a second disk with the same layout is not taken for the first. A copy of the same disk attached as a second volume has the
  same numbers and cannot be told apart: do not attach one.
- The certificate has two copies too, 64 KiB behind the secret. A new one is written over the older copy first, so a power cut leaves the last one. At most 4,060 bytes, one certificate, no chain.

## How it is proven

1. **Model:** first start draws a secret, second start finds the same one, with power cut after each single write in between, the very first one included.
2. **Model:** one damaged copy is repaired, two damaged copies stop HTTPS and draw nothing, and a machine without random numbers gets no secret.
3. **Image:** the build refuses a disk whose partition is not empty.
4. **A real A1,** with the operator's yes: two starts, the same public key both times, then a certificate pasted through Oracle's console connection, its SHA-256 compared, and a browser.

**State 2026-12-30:** 1 and 2 are host tests of `heqk-rootsecret`, and `tools/oci-a1/disk-gate.sh` does the same on a disk in QEMU over seven starts. 3 is in `mkdisk.sh`.
`tools/oci-a1/cert-gate.sh` asks for a certificate over QEMU's serial port, has it signed by an authority made for the test, pastes it, and reads Mission Control over HTTPS as a
client that trusts only that authority, before and after a restart. 4 is open.

## Answered, and left out for now

1. **The first certificate comes in over the serial console** (D5): yes (operator, 2026-12-29).
2. **A copied disk is not noticed by the machine.** It could keep the identity that the firmware gives and refuse to start HTTPS on another machine. That also stops a
   machine that was restored from a backup, until its owner empties the partition. As proposed, this is not built now; D4 says what to do after a copy.
3. **What goes into an image, and how a running machine is changed** (operator, 2026-12-30): an image never holds a secret. Daily changes go through `hsh` or Mission
   Control. Typing on the serial console exists on the cloud machine only, for its set-up and for recovery.

## A1. What a machine has to keep lies on a second disk (operator, 2027-01-01)

**Why.** With one disk, a new image replaces the secret, the certificate and all data. Then a machine cannot be updated or made again without losing what only it has.

**Decided:**

1. **The system disk holds only what is in an image.** It can be replaced at any time.
2. **The data disk holds the rest:** secret and certificate, programs with their data, records. An update never touches it, and it can move to a new machine. D1 and D3 to D5
   stay as they are; in D4, "the disk" is now the data disk.
3. **It is known by partition types that an image never contains.** `mkdisk.sh` refuses to build an image that has one. heqk stops, and says why, when it finds two sets, or one
   on the system disk and one beside it.
4. **Without a data disk there is no HTTPS,** and the console and port 80 say "no data disk". The secret is never put on the system disk instead: the next image would throw it
   away without a word. No machine in use has the old layout, so nothing has to be carried over.
5. **heqk is updated by replacing the system disk, for the start.** That takes a stop, and a person with rights in the cloud account. Two system slots with a trial start, and a
   loader that checks the signature of what it starts, come later. `efiboot` checks none today, so the rights in the cloud account are what protects the system disk.
6. **The order:** data disk, a store with two places for each package, public pages, system slots.

**Open, for the kernel session:**

1. **Who lays out a new data disk?** A cloud gives an empty one, and D2 says that heqk never writes a partition table. Proposed by the software factory: heqk does it once, only on
   the owner's word at the serial console, in the same visit as the first certificate, and only when the disk is empty at its beginning and its end. Not by itself: an empty
   disk that was attached by mistake would otherwise get a new secret, and the machine a new identity.
2. **What ends a trial start that hangs?** The loader stops the firmware's timer. Whether the A1 names a watchdog in its tables is not known. Needed for system slots only.

**How it will be proven,** on the model first, every night: a new system disk with the same data disk, and the data disk at another machine, each with the same key and certificate; no data
disk; two; that of another machine; one that appears later than the system disk; a power cut while a new one is laid out. Then once on a real A1, with the operator's yes.
