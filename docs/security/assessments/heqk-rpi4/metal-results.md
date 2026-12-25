# heqk Pi 4 assessment: live results on the CM5 (2026-12-25)

**Window:** 13:06–13:15Z, 2026-12-25, opened by the kernel session after a fresh flash. Rows approved by the operator.
**Image:** build `rel06c-5a19b63ab` = main at `5a19b63ab` (contains F-01, F-03/F-04, F-05, F-09, F-11, F-12, H-07b, I-01/I-03) plus one uncommitted Wi-Fi driver change (bounded credit probe) and bench features `soctemp,mboxdiag,thermlog`. A debug-access bench image with unprotected config, not a factory image.
**Bench state:** no Shield list on the card (`list=0`); the operator chose parser-only rows. Bench NAT66 up.
**Source:** the Pi 4 on the CM5 AP (`<ws-lan-ip>`); a window-only listener on our own bench test host behind the CM5 WAN (HTTP 8081 v4+v6, TCP 9443). For the window, two temporary host routes on the Pi sent only the listener's addresses via `wlan0`; they were removed afterwards.

| Row | Finding | What was done | Result | Origin |
|---|---|---|---|---|
| AC-6 | F-01 | Kernel session, from the boot log of this flash (first metal boot of main's boot manager) | **PASS, normal service only**: trial boot confirmed, stage-2 isolation and mailbox-page carve rows PASS, clock set and measured, throttled read, RTC read and set. The refusal of a multi-tag request is **not exercised on metal** (the image never sends one); proven on host and QEMU only | metal |
| PB-1 | — | 120 s capture filtered to the CM5's MAC | **PASS**: only a router advertisement every 60 s; nothing else from the target on the air | metal |
| PB-2 | — | One `/api/health`, one TLS handshake | **PASS**: `{"status":"ok","substrate":"heqk","claimed":true}`; certificate `CN=heqk.local`, issuer "HookProbe factory CA (heqk)", valid to 2028-01-17 | metal |
| AC-1 | F-03 | Baseline (not isolated): HTTP to the listener over IPv4 and IPv6. Then the kernel session isolated the Pi 4's MAC in Mission Control (action id 1, 15 min TTL) and the same two requests ran | **PASS**: baseline 204 on both; isolated, both time out and nothing reaches the listener. Before #2874 the IPv6 request would have passed | metal |
| AC-2 | F-04 | While isolated: DNS to the listener host's UDP/53, a raw UDP/53 datagram, and DNS to the AP | **AP half PASS** (the AP resolver still answers). **Outside half INCONCLUSIVE**: nothing listened on UDP/53 and the device does not count frames refused by device policy (`pol_drop` is not incremented on that path), so a timeout proves nothing by itself. The kernel session takes the missing counter as a kernel gap | metal |
| AC-3 | — | `nmap -sS` at 20 pps, ports 1–1024 plus 5353, 7443, 7654, IPv4 and IPv6 | **PASS**: IPv4 only 80 and 443 open, everything else filtered (no RST); IPv6 router address: nothing open | metal |
| AC-4 | F-09 | Two ClientHellos to the listener: SNI `example.org` and SNI `<63 × a>.example.org` (75 characters); the kernel session read `/api/tls` | **PASS (end kept)**: one entry `example.org`, count 2, one fingerprint; no entry with the 63-letter label. Limits: `/api/tls` does not show that a name was cut (the per-hello `sni_cut` mark is not exposed), and "both recorded" is inferred from count 2. Block decision not testable (`list=0`) | metal |
| AC-5 | F-10 | `example.org` over UDP and TCP to the AP resolver | **Baseline only**: UDP answers. No block decision possible with `list=0`; F-10's fragmented and split-TCP cases NOT TESTED (no list, no scapy) | metal |
| AC-7 | F-12 | — | NOT TESTED: needs a second test station | — |
| AC-8 | F-06 | — | NOT TESTED by design: one Wi-Fi association holds one lease, and `client4` drops other source addresses | — |

**Observation O-1 (functional, not a finding).** DNS over TCP to the AP times out for a non-isolated client, and the scan shows 53/tcp filtered. A truncated UDP answer therefore cannot fall back to TCP through the AP resolver.

**Follow-ups raised in the window (kernel session):** a counter for frames refused by device policy, shown in the status block and in Mission Control; optionally expose `sni_cut` in `/api/tls`.

Evidence (archived off-repo, hashes in `evidence/README.md`): `live-20261225.tgz` (Pi-side logs, PB-1 capture, PB-2/AC outputs), `rows.sh`, `listen.py`, `listener.log`.
