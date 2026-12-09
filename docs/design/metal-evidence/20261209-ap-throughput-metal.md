# AP NAT throughput, alone — CM5, 2026-12-09

MVP gap plan 2026-12-09, phase 3 item 2, first half: the AP's NAT throughput with nothing else running. The second
half, the same rows during a planner model job, needs the AP + engine image and comes later.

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
