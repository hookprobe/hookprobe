# TLS server stored as an LZ4 block — CM5 trial, 2026-12-08

**Change:** `el0_tlshost.elf` (255,128 B) is stored in the kernel image as an LZ4 block (192,708 B, own codec in
`hal/src/lz4.rs`, round-trip checked at build time) and unpacked into a kernel buffer at every load and reset.
The shipping image goes from 5,111,688 B to 5,050,248 B (61,440 B freed under the 5,242,880 B HBoot limit).

**Run:** the shipping feature line plus `bench-nocommit` (5,037,968 B), installed by OTA as a trial on the
bench CM5, Mission Control probed over HTTPS during the trial, then back on the committed image.

| Step | Result |
|---|---|
| Trial boot | `[HBoot-AB] PASS` at t=+10,612 ms; `[OTA] this boot: Trial(97)` |
| TLS server from the unpacked image | `[MC-TLS] HTTPS ready on :443` (TLS1.3 CHACHA20_POLY1305 / X25519 / ECDSA-P256, EL0 server) |
| HTTPS during the trial (4 probes, 8 s apart) | `/` 302, `/api/health` 200 (49 B), `/api/status` 401 (no session), each about 7 ms after the first |
| Trial health | `[OTA] trial healthy (AP serving + WAN usable for 30 s)`; the bench image does not commit, as designed |
| Back on the committed image | `/` 302, `/api/health` 200, `/api/status` 401 |

Logs: `~/heqk-metal-logs/20261208-size/` on the bench host (`run.txt`, `serial-lz1n.txt`, `ota-lz1n.log`).

## Step 2 — every EL0 server image packed (same day)

**Change:** `build_el0_crate` packs every EL0 ELF (`pack_elf`, round-trip checked); `kernel/src/packed.rs`
(`packed_elf!`) unpacks at every call; the callers unpack once per load / reset / restore and copy every segment
through a bounds-checked slice. `el0srv` keeps the image's function, not a slice, so a restore unpacks again from
the signed bytes. Converted: el0-wpa, el0-wifi, el0-lansvc, el0-hsh, el0-neuro, and the TLS server onto the same
macro.

**Sizes:** shipping line + `bench-nocommit` 5,037,968 → 4,984,712 B (−53,256 B). **The full shipping line plus
`apmodel` is now 5,202,240 B: it fits the 5 MiB slot** (40,640 B to spare).

**CM5 trial (never commits):** in the trial boot every server came up from its packed image: `[MC-TLS] HTTPS ready`
(probes `/api/health` 200), `[LANSVC] ... loaded`, `[HSH] ... loaded`, `[EL0-WIFI] ... loaded` (bring-up 3,268
register ops in el0-wifi), `[EL0-WPA] ... loaded`, PT + PMK derived, GTK/IGTK generated and installed, `[NEURO]
el0-neuro loaded (ABI v1.1)`. `[OTA] trial healthy`. The trial boot's planned el0-lansvc rung restart (the reset path,
re-unpacking) recovered (`[SUPERV] prev #1 el0-lansvc planned rung restart -> recovered`). Back on the committed image
afterwards. Logs: `serial-lz2n.txt`.
