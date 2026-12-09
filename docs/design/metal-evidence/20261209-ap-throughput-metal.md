# AP NAT throughput, alone and during a model job — CM5, 2026-12-09

MVP gap plan 2026-12-09, phase 3 item 2: the AP's NAT throughput with nothing else running, then while the
device's own model explains an incident on a worker core.

**Result: a model job costs the AP nothing measurable.** TCP up 110.6 Mbit/s during a job against 111.9 alone; down
104.2 against 103.0. See "During a planner model job" below.

**Image:** `b4b-409094b7d`: the shipping line plus `wifi-diag`, on 36/80. **Client:** the bench Pi 4's onboard
`wlan0`. **Server:** iperf3 on the fortress, on the CM5's WAN segment (VLAN 100), 15 s TCP runs and 10 s UDP runs.

The server listens on a temporary documentation address, 198.51.100.1/32 on the fortress, which was removed
afterwards. The CM5 rightly refuses the Pi's traffic to the fortress's own private address, 10.100.0.1 (A-01:
private upstream addresses are blocked by default). The SYN never left the CM5.

| Row | Result |
|---|---|
| TCP, client → internet (through NAT) | **111.5 Mbit/s** |
| TCP, internet → client | **103.9 Mbit/s** |
| UDP, client → internet, 100 Mbit/s offered | 43.3 Mbit/s, 53.7 % loss: **rule 132 enforced its cap**, as designed |
| UDP, internet → client, 100 Mbit/s offered | 41.2 Mbit/s, 57.3 % loss: the air; the Wi-Fi TX queue dropped 52,445 frames |

**Reading the UDP rows:**
- Upload: a LAN device sending one-way UDP to the internet is capped by rule 132 (`UDP flood from one LAN device
  (DROP, ratelimit_enforced)`, operator 2026-12-01). So the upload figure is the cap, not the link.
- Download: this is the radio. The Pi's onboard Wi-Fi reports 24–87 Mbit/s TX rates, and the AP's Wi-Fi queue drops
  what the air cannot carry.

TCP adapts to both limits, and its figures are the ones to compare with the planner half. They also sit in the
range of the earlier AP + NAT measurements (120–160 Mbit/s, measured with a different client setup).

Logs: `~/heqk-metal-logs/20261209-thru/` on the bench host (iperf3 JSON per row).

## During a planner model job (second half)

**Image:** `tpln-ce82790de` = the shipping line + `planner` (bench, never commits), 5,221,200 B. The `planner`
feature loads the device's model in place on worker core 1 and serves `/api/planner/incidents/:id/explain` (G3,
`20261208-planner-metal.md`). **Client, server, temporary address:** as above; channel 36 (5180 MHz) at -55 dBm, the Pi reporting a 24 Mbit/s
TX rate. Each run is 15 s TCP; each "during" run starts 4 s after the press and ends before the job does.

| Row | alone | during a model job | after |
|---|---|---|---|
| TCP, client → internet | 111.9 Mbit/s | **110.6** (job 1: 80.6 s, the whole run inside it) | 110.9 |
| TCP, internet → client | 103.0 Mbit/s | **104.2** (job 2: 60.4 s, the whole run inside it) | 104.2 |

- Both answers came back (`200`, an `answer` and an `explanation` each).
- The AP loop's worst gap over the boot was 465 ms, during the model load and jobs; the watchdog is 16 s.
- After the image's 1,200 s an IN1 power cycle brought the committed image back (`Cold build=mute-42f8ba23e`).

**Reading:** the model runs on a worker core. The AP loop, the Wi-Fi bus and NAT stay on core 0, and the job reads
its model in place without copying it. The ±1 % differences are run-to-run noise: the "after" rows match "alone".

Logs: `~/heqk-metal-logs/20261209-thru-pln/` on the bench host (`run.txt`, iperf3 JSON per row, serial).
