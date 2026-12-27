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

# Second window (2026-12-26)

**Window:** 17:23–17:25Z, opened by the kernel session after a flash approved by the operator there. Rows from the set the operator approved on 2026-12-25.
**Image:** main at `c4d2d1db9` (contains #2928, #2955, #2956) plus bench features `soctemp,mboxdiag,thermlog,wifi-diag,graphsrv,quictap,svcdeps`. Kernel session: image file sha256 `1c6630def1494247478ce225d4f9093d280706bedd342fe4e2281a5b23d72102`. A bench image, not the shipping payload.
**Bench state:** still no Shield list (`list=0`). Pi 4 on the AP with the default Shield profile, no pause. One temporary host route on the Pi, removed afterwards.
**Counters** were read by the kernel session on the CM5 console.

| Row | Finding | What was done | Result | Origin |
|---|---|---|---|---|
| AC-2 (rerun) | F-04 | Control, not isolated: 3 UDP/53 packets to the test host behind the WAN. Then isolated (action id 1, 600 s) and the same 3 packets plus one query to the AP | **PASS**: control answered "connection refused" 3 times, device-policy counter 0; isolated: no reply, counter 0 → 3; the AP query was answered. This closes the half that was inconclusive on 2026-12-25 | metal |
| AC-4b | H-10 | One TLS 1.3 ClientHello of 1,644 bytes, sent as 1,200 + 444 with the whole name in the second part | **PASS for reading**: one `/api/tls` entry with the full name, count 1, `sni_cut` false, no nameless twin. Refusing a blocked name in a split hello: NOT TESTED on metal (`list=0`), QEMU only | metal |
| AC-5 (fragment) | F-10 | One whole UDP query to the AP, then the same query in two IP fragments | **PASS**: whole query answered; fragmented one no reply, `frag_query` 0 → 1 | metal |
| AC-5 (TCP) | O-1 | One DNS query over TCP to the AP | **PASS**: answered (NOERROR, 2 addresses). O-1 is closed | metal |

The Shield query counter matched the queries sent (6 before isolation, 7 after: the 3 refused packets never reached Shield). After the lift the Pi reached the test host again (HTTP 204).

Still NOT TESTED on metal: split or pipelined TCP/53 queries (rest of F-10), F-14 and DNS over QUIC (all fixed in #2961 after this window), AC-7, AC-8.

Evidence: `live-20261226.tgz`, `rows2.py`, `listen2.py` (hashes in `evidence/README.md`).

# Third window (2026-12-27)

**Window:** 08:59–09:01Z, opened by the kernel session after a flash approved by the operator there. The four rows were approved by the operator on 2026-12-27.
**Image:** main at `14a69326c` (contains #2961 and #2973) plus one bench diagnostics commit and the features `soctemp,mboxdiag,thermlog,wifi-diag,graphsrv,quictap,svcdeps`. Kernel session: image file sha256 `85a2665da91a5ede87130b86728a311f0c74599bb8ccf9936311b68808d941aa`. A bench image, not the shipping payload.
**Bench state:** no Shield list (`list=0`, `allow=0`), `encrypted_dns=block` (the default), Pi 4 on the default Shield profile, no pause. The refused name is `dns.google`, one of Shield's built-in DNS-over-HTTPS names. Two temporary host routes on the Pi, removed afterwards.
**Counters** were read by the kernel session on the CM5 console after each row, all from a zero baseline.

| Row | Finding | What was done | Result | Origin |
|---|---|---|---|---|
| V6 | F-14 | UDP/53 over IPv6 to the test host, where nothing listens: an ordinary name, then the refused name | **PASS**: the ordinary name was forwarded ("connection refused" from the host); the refused name was answered NXDOMAIN by the AP. `v6_answered` 1, bypass signal `doh` 1 | metal |
| DOQ | F-14 | One packet to UDP/853 on IPv4 and on IPv6; UDP/854 as control | **PASS**: controls reached the host; 853 refused with an ICMP error on both. `doq_refused` 2, `v6_refused` 1 | metal |
| TCP | F-10 | TCP/53 to the AP: an ordinary name split in two; the refused name split mid-message, split after the length prefix, and pipelined behind an ordinary query | **PASS**: the ordinary name was answered; the refused name was reset all three times. `tcp_joined` 3, `tcp` refusals 3, `tcp_unchecked` 0 | metal |
| DOH | H-10, #2973 | TLS ClientHello to the test host: ordinary names whole (179 B) and split (1,200 + 444 B); the refused name whole and split | **PASS**: both ordinary hellos arrived with their names. Refused name: nothing of the whole hello arrived; of the split one only the first 1,200 B, without the name. `doh_tls_refused` 9 for two connections, because each retransmission counts | metal |

This is also the first metal proof that a split ClientHello is refused by name (open since the second window). It used the built-in DNS-over-HTTPS names; a refusal by rule 126 from the Shield list stays QEMU only.

**Observations, not findings:**

- The same refused name counts as bypass signal `doh` over UDP, but as `blocked`/`tcp` over TCP. What is refused is right; the statistics differ by path.
- Two DNS-over-QUIC refusals gave one `dot` bypass signal. Cause not checked; probably the per-device log bound.
- A refused hello is fingerprinted and listed in `/api/tls` on every retransmission (count 9).

Still NOT TESTED on metal: the reset of a TCP DNS reply with a blocked CNAME and the CNAME check on IPv6 replies (both need a list and a zone we control), TCP/53 and TCP/853 over IPv6, names from a Shield list, a real phone or browser, AC-7, AC-8.

Evidence: `live-20261227.tgz`, `rows3.py`, `rows2b.py`, `listen3.py`, `win3.sh` (hashes in `evidence/README.md`).
