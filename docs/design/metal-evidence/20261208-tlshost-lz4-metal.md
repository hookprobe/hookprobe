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
