# Service resilience: watchdog, supervision, recovery

Source analysis at `8aa47b83f`. Nothing was exercised on the device.

| Mechanism | Where | Assessment |
|---|---|---|
| Hardware watchdog (BCM2712 PM, 16 s, petted through HBoot `hvc #3`, armed after the trial confirm) | `kernel/src/rtwdog.rs:1-80` | Resets to the same committed slot |
| A/B trial boot + health-gated OTA commit (AP serving + WAN usable, else revert) | `kernel/src/abboot.rs`; `main.rs:984-1035, ~4886-4920` | Sound in design |
| Panic → crash record (DRAM, lost on power cut) → reset | `arch-aarch64/src/lib.rs:254-274`; `crashrec.rs` | **No loop limiter for kinds 1 and 2 (F-07)** |
| EL0 server supervision: reset image + control page, backoff 50 ms → 5 s, journal | `el0srv.rs:449-498`; `hal/src/superv.rs:490-500` | Bounded. Only Wi-Fi may escalate to a reboot. |
| Wi-Fi ladder: kick, bounce, reload ×2, one reboot, then Wi-Fi off (Degrade) for that boot; 15-minute backoff | `wifiheal.rs:31-44,291-394`; `rtwdog.rs:199-206` | Bounded. Degrade detection depends on the DRAM crash record (a cold boot loses it). |
| Recovery audit trail | RAM journal (`superv`), `/api/recoveries`, crash record, first 40 `[EL0-FAULT]` console lines | Auditable while up; **nothing persists across power loss** (the `superv.rs` header says so) |

## Can a service fake its own health?

Yes, in part:
- `H_STATUS` and the stream beat are written by the server itself (`el0srv.rs:473,494-497,644`).
- Only `el0-tlshost` has a kernel-side known-answer probe.
- `lansvc` and `hsh` are checked only on the shape of their replies (length, status).
- Wi-Fi health uses signals the server does not write (firmware TX credits, FWHALT), apart from its own fault count.

So a subverted but still-running service could keep reporting healthy. This becomes a finding only
together with a way to subvert a service. Until then it is a design note.

## Over-the-air escalation (to test, receive-only rules apply)

If an over-the-air attacker can repeatedly fault `el0-wifi` or halt the firmware, the ladder ends in
one reboot and then Wi-Fi off for that boot (`wifiheal.rs:306-327`). Exercising this needs the bench
`wifi-inject` feature or replayed captures. **No 802.11 transmission from the assessment, by bench rule.**
