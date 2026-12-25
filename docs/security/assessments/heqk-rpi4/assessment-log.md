# Assessment log

Times are UTC. Every action on the bench is listed, including ones whose results were thrown away.

| Time (2026-12-24) | ID | Action | Origin | Result |
|---|---|---|---|---|
| 20:37 | — | Pinned source at `8aa47b83f` (origin/main) | source | — |
| 20:39 | RC-00 | Read-only survey of the Pi 4 over SSH (OS, interfaces, routes, DNS, tools, sudo rules, ARP/ND table) | Pi 4 | Recorded in [environment.md](environment.md) |
| 20:40:30–20:41:08 | RC-01 | 3 × ICMP echo to `<target-lan-ip>` at 1/s; 2 × ICMPv6 echo to the target's link-local address; `tcpdump -s 256` on `wlan0`, filter = target host/MAC + ICMPv6/DHCPv6, stopped at 2000 packets after 2.3 s | Pi 4 → CM5 | Reachable on both. The capture holds only another session's iperf3 flow (port 5201, mis-decoded as HTTP); no conclusion drawn. Evidence: `rc0-passive-20261224T204035Z.pcap` sha256 `5482894865dcd4bf1335b9d2aafb66c08da35b135419678381dca73c36cd6bf3`, log `rc0.log` sha256 `b6f2b2289efc6559f286bd4b789d1e0edf2011f8c27a9d9c5d7f222fdfbb31e9` (local archive) |
| 20:41:15–20:42:05 | RC-02 | tshark summary of the RC-01 capture on the Pi; `ss`/`ps` to identify the load | Pi 4 | The load is `iperf3 -c <bench-iperf-server> --bind-dev wlan0 -t 60` from the kernel session |
| ~20:45 | — | The kernel session reports the REL-06 24-hour thermal run (20:30Z 12-24 to ~21:45Z 12-25) and asks for no Pi or CM5 activity; RC-00..RC-02 timings sent so it can mark the cycles | — | **All Pi/CM5 activity stopped.** Static audit only. |
| 20:50–22:30 | SA | Static audit at `8aa47b83f` by three read-only mapping passes (network surface, trust chain, supervision/memory safety); every reported item re-read in source before acceptance | source | F-01..F-07, H-05/H-07/H-08; each sent to the kernel session the same evening |
| ~22:10 | SA-01 | Offline model of the NAT mapping hash for one client address | dev host, offline | Single probe run of 4,096 vs 24 for uniform keys (F-05) |
| ~22:40 | — | The kernel session confirms F-01, F-03 and F-04 in source and is drafting fixes. It corrects the timeline: RC-00..RC-02 fell in its 30-minute trial; REL-06 began 21:01Z. It asks that findings stay off GitHub until fixes merge | — | **This folder stays uncommitted until fixes are merged and the operator agrees.** F-05 model path sent for the fix's unit test |
| 21:02 | — | Operator: approve the test plan; keep the assessment local and push only after the F-01/F-03/F-04 fixes merge | — | Committed locally (`5236520cf`), not pushed |
| ~21:10 | SA-02 | Offline sPCG32 state recovery (exact smoltcp 0.13.1 algorithm), 4 runs | dev host, offline | True state recovered from two outputs every time, 10–16 s each; H-08 becomes F-08 |
| ~21:25 | SA | Rule 126 / SNI review | source | F-09 confirmed (64-character head kept, suffix lost); H-10 raised (multi-segment ClientHello) |
| ~21:35 | SA | Shield parse review (N7) | source | F-10 (fragments, split/pipelined TCP); pointer/QDCOUNT/opcode forms judged not practical (resolvers reject them) |
| ~21:45 | SA | Wired eth1 / lease ownership review (N4) | source | F-11 |
| ~21:50 | REV | Read-only review of the kernel session's draft fixes for F-01 (`~/wt-mbox`) and F-03/F-04 (`~/wt-devpol`) | source | Both look right; remarks sent (OTP words linger in HBoot's buffer, TCP/53 to the AP in quarantine, remote-IP holds have no IPv6 counterpart) |
| ~21:55 | SA-03 | Synthetic model of ClientHello segmentation for H-10 | dev host, offline | SNI outside segment 1 in about 43–47% of Chrome-like post-quantum orders |
| ~22:00 | REV | Read-only review of the F-11 draft (`~/wt-wiremac`) | source | Closes takeover of a present station; residuals (absent station, reassociation gap) sent; F-11 impact corrected; design note D-01 (MAC-keyed quarantine evadable by MAC change) |
| ~22:20 | SA-04 | Host unit test of unchanged mcauth.rs login logic | dev host, offline | F-06 confirmed: owner Throttled after 60 failures from 12 other addresses |
| ~22:35 | SA-05 | Host test of smoltcp 0.13.1 neighbour cache + source path main.rs:5709 | dev host, offline | H-05 promoted to F-12 (Low) |
| ~22:50 | SA-06 | Source trace of excursion syscalls | source | H-07b recorded; QEMU row requested |
| ~23:05 | SA-07 | Trust-chain hypotheses H2, H8, H12 checked in source | source | Closed as informational I-01..I-03; H5, H7, H9, H11 still open |
| 2026-12-25 | NOTE | Kernel session reports fix drafts #2874 (F-03/F-04), #2875 (F-11), #2878 (F-01); bench CM5 down since 2026-12-24 23:58Z (Wi-Fi firmware TX freeze in the thermal run; self-heal fix draft #2877) | — | No metal rows possible until the operator decides on a power cycle; this assessment does not touch the unit |
| 2026-12-25 | SA-08 | Trust-chain hypotheses H5, H7, H9, H11 checked in source | source | H5 -> F-13 (Low); H7, H9, H11 -> I-04..I-06. Note: reading attest_keys.rs displayed the software AK bytes in the session's tool output; they are not reproduced in any file of this assessment |
| 2026-12-25 ~03:10 | NOTE | Fix PRs merged by the operator: #2874 (`4f02787db`), #2875 (`44b3b9e67`), #2878 (`c8e819f9c`), plus Wi-Fi self-heal #2877 (`b376aa462`); fix code confirmed present on origin/main. CM5 reflashed 03:05Z, new 24 h thermal run until ~2026-12-26 03:45Z | — | No Pi 4 / AP traffic from this assessment until then; live rows afterwards with operator approval |
| 2026-12-25 ~10:00 | NOTE | Merged: #2884 (F-05), #2886 (I-01, I-03), #2902 (H-07b), #2904 (F-09); F-12 in gate; F-08 needs a dependency decision. Thermal run ended early ~09:49Z (Wi-Fi firmware TX freeze x4, one CM5 restart); CM5 still on the thermal image | — | Live rows still need operator approval and a main build with the fixes on the CM5 |
| 2026-12-25 13:06–13:15Z | LIVE | PB-1, PB-2, AC-1..AC-5 from the Pi 4 on image rel06c-5a19b63ab; AC-6 by the kernel session from the boot log | Pi 4 wlan0 → CM5; listener on our bench test host | See `metal-results.md`: F-03 PASS on metal; F-09 end-kept PASS; F-04 outside half inconclusive; F-01 refusal not exercised on metal; O-1 |
