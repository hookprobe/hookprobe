# heqk on the arm64 cloud — OCI Ampere A1 target

ADR 0047 port item 10 ("VM/cloud: virtio-pci, UEFI boot … arm64 cloud is closest";
the heqk-everywhere report dated 2026-10-09, in the REPO-ROOT design docs folder — not
`os/kernel`'s local canon, which validate.sh checks). First cloud: Oracle OCI `VM.Standard.A1.Flex`
(the instance that runs hookprobe.com today).

## Why there is no `/dev/kvm` on the A1 — and why heqk doesn't need it

The A1 is a Neoverse-N1 (ARMv8.2). Nested virtualization on Arm needs FEAT_NV (v8.3/v8.4), so
the hypervisor cannot give the guest EL2 and the guest can never offer `/dev/kvm`. No OCI
setting changes that; only bare-metal shapes expose EL2. heqk does **not** need KVM: it boots
**as the guest kernel** at EL1, replacing Ubuntu in the VM.

## Device model (measured on the real instance, 2026-11-09)

| | OCI A1 guest |
|---|---|
| CPU / EL | Neoverse-N1 (MIDR part 0xd0c), **EL1** only |
| Firmware | UEFI 2.7 (edk2) + **ACPI only**: FACP APIC PPTT GTDT MCFG SPCR DBG2 IORT BGRT (+DSDT), no DTB |
| IRQ | **GICv3** (+ITS), virtual timer PPI 27 |
| Console | **PL011** (SPCR), ttyAMA0 |
| PCI | QEMU gpex host bridge 1b36:0008, ECAM via MCFG, PCIe root ports |
| NIC | **virtio-net 1af4:1041**, modern-only virtio 1.0, MSI-X |
| Boot volume | **virtio-scsi 1af4:1048** behind a root port (not virtio-blk) |
| Other | virtio-gpu 1af4:1050, qemu-xhci |

`run-oci-a1.sh` reproduces this in QEMU (`virt,gic-version=3,virtualization=off,acpi=on`,
`-cpu neoverse-n1`, AAVMF, modern-only virtio-pci). The efiboot probe checks it: **18/18 match.**

## Files

| | |
|---|---|
| `run-oci-a1.sh <disk.img>` | boot a disk on the OCI A1 QEMU model |
| `mkdisk.sh <out> <BOOTAA64.EFI>` | the system disk: GPT + FAT32 ESP and nothing else; `MKDISK_QCOW2=1` also writes the OCI-importable `.qcow2` |
| `boot-heqk.sh [outdir]` | build heqk `--features cloud` → embed in efiboot → disk → boot. `PROBE_ONLY=1` = probe disk only, `BOOT=0` = build only |
| `disk-gate.sh [outdir]` | the disk: `[P-scsi]`, `[P-scsi-write]` (feature `scsigate`, never shipped): two starts with one pair of disks, as unit 0 and as unit 1, and with an empty volume in front; `[DISK]`: a new system disk, no data disk, two, one that comes late (ADR 0097 A1; `mkdata.sh` makes the small data disks); `[P-pages]`: two places for pages, an update while the old ones are read, and the way back from a damaged one. `OCI_ACCEL=hvf` or `kvm` runs it on the Arm cores of the host |
| `cert-gate.sh <outdir>` | setting a machine up over the serial console (ADR 0097 A1, D5; feature `vmgate`, never shipped): an empty disk becomes the data disk, then the first certificate: request, signed by an authority of its own, pasted, HTTPS read with it, restart, replaced, and the same again after a new system disk. With `SITE=1` and an image with `sitegate`: a website for visitors beside Mission Control with a certificate of its own, and the owner brings the next one |
| `oneshot-probe.sh <user@host>` | live test WITHOUT an image import: on a **throwaway** Oracle Linux/Ubuntu A1, put the probe on the ESP, arm a one-shot GRUB chainload, reboot. The probe prints `[OCI-A1-model]` on the serial console and powers off; starting the instance again returns the normal OS. Refuses the production host (by name and by its running containers) |
| `../../efiboot/` | the UEFI entry: read-only hardware probe (`[OCI-A1-model] PASS/FAIL`), plus with `HEQK_IMAGE=` a bounds-checked ELF loader → ExitBootServices → MMU off → heqk at EL1 |

## Port status (QEMU OCI model)

| Step | State |
|---|---|
| 0. QEMU target matching the real A1 | ✅ probe 18/18 |
| 1. UEFI boot (efiboot loader) | ✅ heqk unmodified boots P0–P3 (EL1, MMU, W^X, caps, EL0) |
| 2. GICv3 (`kernel --features cloud`) | ✅ timer IRQs live. Review fixes (2026-11-09, verified on the real A1 by the hookprobe-com agent): 24-bit INTID ack (LPIs ≥ 8192), per-SPI trigger (level for PL011/INTx; edge kept for the CM5-parity `enable_spi`), correct GICD_IROUTER Aff3[39:32], GICv4 VLPIS stride, loud (not silent) RWP/redistributor failures |
| 3. virtio **PCI** transport | ✅ `virtio_transport` (mmio + pci-modern) under both virtio-net drivers; `pci.rs` ECAM; `Mmu::map_mmio` (ECAM 0x40_1000_0000 identity, 64-bit BARs at 0x80_0000_0000+ via translated high L1 slots); enables MEM+bus-master (firmware leaves the NIC off). `[P5b]` PASS over virtio-pci, `[DRV]` grants the NIC's PCI config page to the EL0 driver. **Full default sequence `[ALL] … GREEN` on the OCI model.** |
| 4. ACPI hand-off (efiboot passes RSDP; GIC/UART/ECAM from MADT/SPCR/MCFG, not constants) | ❌ not blocking on OCI A1 — the real A1's ACPI was checked and every constant matches; needed for other clouds |
| 5. virtio-scsi (boot/data volume) | ✅ on the model; **on a real A1 (2026-12-29): 30 starts, each found what the one before had written, `[P-scsi-write] PASS`.** That disk says it has no write cache, so the driver does not tell it to empty one (before that change `flush` failed there); `[P-scsi]` names the cache. `hal::scsi` + `hal::gpt` (what is said to the disk and how answers are judged; tests on the build host), `arch-aarch64/src/virtio_scsi.rs` (the queue), `kernel/src/clouddisk.rs`. The disk is found at any target and unit, through REPORT LUNS. `[P-scsi]` at every start; Mission Control reads `OWNER.TXT` and `MCTLS.CRT` from the EFI partition. **A cloud image only reads.** Writing and flushing are in the driver (`p15-write`), refused outside one opened partition and always in the boot partition; which partition holds the root secret, the records and the website is not decided |
| 5b. PSCI power + SMCCC TRNG (`smccc.rs`, in `cloud`) | ✅ on the model. Exits/faults use PSCI SYSTEM_OFF/RESET instead of semihosting (`hlt #0xf000` is undefined on a real VM → the first exit/fault would have re-faulted). `HwTrng` cloud leaf = hypervisor SMCCC TRNG (TRNG_RND64), strict/fail-closed; non-PSCI ids only after `PSCI_FEATURES(SMCCC_VERSION)` says SMCCC ≥ 1.1 (an HVC with a non-PSCI id is UNDEFINED without EL2). Model: `PSCI 1.1, TRNG ABSENT → fails closed`. Real A1 (2026-12-29): `PSCI 1.0`, `TRNG v1.0 two-sample OK`, and SYSTEM_RESET starts the machine again |
| 6. Cloud identity root (ADR 0097) | ✅ on the model: a software key from a secret on the machine's data disk, drawn at the first start; the A1 has **no vTPM** and Secure Boot is off (measured). **On a real A1 (2027-01-01):** the second disk answers at 1:1 beside the system disk at 0:1, the secret was drawn once and is the same after a restart, a stop, and with a new system disk. **2027-01-02:** two websites in one signed package, changed while it ran, and the form for messages (ADR 0097) |

Measured A1 CPU features (hookprobe-com agent): AES, SHA-1/SHA-2, CRC32, LSE atomics; **no** SHA-3/SHA-512, pointer-auth or RNDR — crypto must not assume those.

## Live test on real OCI

**Never on the production instance.** It serves hookprobe.com / MSSP. Use a separate instance:
import `disk.qcow2` as a custom image (UEFI firmware, paravirtualized launch mode), launch a
small A1.Flex from it, and watch the **serial console connection**. Start with the probe-only
image (`PROBE_ONLY=1 BOOT=0 MKDISK_QCOW2=1 boot-heqk.sh`): if it prints `[OCI-A1-model] PASS`,
the QEMU model matches the real A1 and every later step can be developed locally. The tenancy's
free A1 allowance (4 OCPU / 24 GB) is fully used by production, so the test instance needs
credits or a resize.

## The data disk of a new machine (ADR 0097 A1)

A machine has two disks. The system disk comes from an image and can be replaced at any time; that is how heqk is updated. The data disk holds the key, the certificate and the data.

1. Attach one empty disk of at least 11 GB, paravirtualized. Oracle does that only while the machine runs (tried on 2027-01-01): start it, attach the disk, then restart it before
   anything else. Until then heqk says that it has no data disk.
2. Open its serial console. Oracle opens one only for a machine that has been started. heqk shows the disk, its size, and the words to type: `new identity <size>`. **If the machine had a data disk before, stop and attach that one.**
3. The machine starts again and has its key.

An update: stop the machine, put the disk of a new image in the place of the system disk, start it. Nothing else is to be done. While Oracle changes the disk, the old and the new one
both exist for about half a minute.

## HTTPS on a new machine (ADR 0097 D5)

1. Open the machine's serial console and wait for `[CERT] this machine has no certificate yet`.
2. Type `certificate example.org *.example.org` and press Enter. The request appears.
3. Have it signed. At Cloudflare: SSL/TLS, Origin Server, Create Certificate, with your own CSR.
4. Paste the certificate into the console, with its first and its last line. Compare the SHA-256 that heqk shows with the one of the authority or of
   `openssl x509 -in cert.pem -noout -fingerprint -sha256`.

HTTPS runs at once and after every restart. **Never paste a private key:** the machine makes its own and it never leaves it.
