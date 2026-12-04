# M2.1 on the CM5: the three worker cores started in the AP image (2026-12-04)

Two images from the same tree (main b704b24fc + this change), by OTA, one after the other:

- **smp**: the shipping flavour plus `smp` (`hboot,apmc,wifi-bigtx,appersist,wpa3,neuro,ari,emmchs,gem-async-tx,smp`),
  image sha256 `e950d80dd022bb9e…`.
- **base**: the shipping flavour alone, image sha256 `ee395f736f964778…`. The bench stays on it.

Rows: `20261204-m21-smp-ap-rows.txt`. Full logs on fortress: `~/heqk-metal-logs/20261204-m21-smp-ap/`.

## Result

| Row | smp | base |
|---|---|---|
| Worker cores | `[SMP] PASS cores=4`: 3 of 3 serving, start cost under 1 ms | none (core 0 only) |
| A/B confirm (15 s budget) | t = +10,610 ms | t = +10,302 ms |
| OTA health check | COMMITTED | COMMITTED |
| Throughput, median of three runs | 95.4 / 95.1 / 95.1 Mbps | 92.6 / 93.1 / 92.8 Mbps |
| el0-wifi CPU under load | 357 to 361 per mille | 335 to 392 per mille |
| `[SMP beat]` over the run | 38 of 38 beats: 3 workers, 3 answering | n/a |
| Idle ping to the AP, 50 packets | 0 % loss, avg 42.3 ms | 0 % loss, avg 42.4 ms |
| Kernel payload (ceiling 3,137,736 B) | 3,081,896 B, headroom 55,840 B | 3,061,416 B, headroom 76,320 B |

- The workers cost nothing measurable on the AP path: the smp image was not slower than the baseline in the same
  hour. Both were under the 96 Mbps floor of the throughput check this evening (radio conditions; the baseline too),
  so the floor says nothing about this change.
- The feature costs 20,480 B of the kernel payload.
- Each idle worker takes its 1 kHz timer tick (about 15,000 ticks per 5 s over the three). That is a wake-up rate to
  revisit with the thermal budget (M2.4).

## Run 1: the degrade path, seen on metal

The first image asked each worker for its first job's answer before the worker had published its interrupt mask, so
all three were left out: `[SMP] DEGRADED cores=1`, three `left out: no answer to its first job` lines. The image
still booted, confirmed at +10,628 ms and was committed by the OTA health check, with the AP serving on core 0 as
without the feature. That is the intended behaviour for a worker that does not come up. The check was fixed (the
doorbell is rung once the mask is there) and run 2 is the table above.

## 1 h with the workers up, then Gate-R (2026-12-04 23:47 to 2026-12-05 00:56)

Same smp image (`e950d80dd022bb9e…`), one throughput run every 5 minutes for an hour:

| Row | Result |
|---|---|
| `[SMP beat]` | 721 of 721 beats: 3 workers, 3 answering |
| Throughput, 12 medians | 93.3 to 98.7 Mbps (98.7, 93.5, 94.9, 94.9, 95.0, 98.4, 95.8, 95.1, 96.1, 95.9, 93.3, 94.8) |
| Panic, exception, watchdog reset | none |
| Worst core-0 loop gap | 453 to 497 ms, the same as without workers (the status block's console output, see below) |

Then the Gate-R matrix on the same flavour plus `apsepdiag` (image `f66a9f383141ec06…`, payload headroom 43,536 B),
workers started (`[SMP] PASS cores=4`, 74 of 74 beats with 3 answering during the matrix):

`GATE-R[ap]: PASS (31/31 heqk-owned rows proven (6 of them on the LAN side: F1, F5, F8, F9, F10, L3); 2 off-device: L5/L6)`

Logs on fortress: `~/heqk-metal-logs/20261204-m21-smp-1h/`, `~/heqk-metal-logs/20261204-m21-gate-r-smp/`.

### Found on the way: core 0's longest stall is the console

`[P11-AP3 prof]` shows one loop iteration of 441 to 470 ms in every 5 s window, with and without workers; every other
phase stays under 1.1 ms. It is the status block: about 5.1 KB written synchronously at 115200 baud (446 ms). The fix
is its own change (deferred console output, feature `conring`).

### Temperature: not through the firmware mailbox

A first attempt read the SoC temperature with the firmware's GET_TEMPERATURE tag. HBoot's mailbox proxy has to allow
the tag, and an image with a changed HBoot is refused over OTA by design (boot-loader updates are USB-only). So that
route cannot reach installed devices and was dropped. The SoC's own sensor (`avs-monitor@7d542000` in the firmware
tree, coefficients -550 / 450000) read from EL1 is the route for M2.4.

## Not covered

- No QEMU gate: the path needs HBoot's core start (`hvc #4`) and is CM5 only. The shared SMP gates (`smpboot`,
  `smpmetal`) cover the same start code with their own checks.
- Temperature is not measured yet (see above): the enclosure run of M2.4 needs it.
- The workers have no work yet. M2.2 gives them the handshake maths.
