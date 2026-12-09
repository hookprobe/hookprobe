# Doc 99: CICIoT2023 rerun through heqk (detbench, QEMU)

| capture | replayed | benign frames | malicious frames | unmatched | alerts on malicious | alerts on benign | alerts on unmatched | malicious dropped | benign dropped | over cap | s |
|---|---|---|---|---|---|---|---|---|---|---|---|
| benign-1 | yes | 1230215 | 0 | 0 | 0 | 66 | 0 | 0 (0.00%) | 0 (0.000%) | 0 | 411 |
| ddos-ackfrag | yes | 0 | 740764 | 0 | 2 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 0 | 2674 |
| ddos-icmp | yes | 0 | 2993956 | 0 | 1 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 885 |
| ddos-icmpfrag | yes | 0 | 1679882 | 0 | 18 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 0 | 5683 |
| ddos-pshack | yes | 0 | 2989237 | 0 | 4 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 1398 |
| ddos-rstfin | yes | 0 | 2804535 | 0 | 1 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 1483 |
| ddos-syn | yes | 0 | 2097699 | 0 | 18 | 0 | 0 | 1913704 (91.23%) | 0 (0.000%) | 1 | 1022 |
| ddos-synonymip | yes | 0 | 2716557 | 0 | 3 | 0 | 0 | 2665547 (98.12%) | 0 (0.000%) | 1 | 1073 |
| ddos-tcp | yes | 0 | 2984456 | 0 | 43 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 1236 |
| ddos-udp | yes | 0 | 2991571 | 0 | 17 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 361 |
| ddos-udpfrag | yes | 0 | 1103074 | 0 | 7 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 0 | 4667 |
| dos-syn | yes | 0 | 2978849 | 0 | 9 | 0 | 0 | 2614363 (87.76%) | 0 (0.000%) | 1 | 927 |
| dos-tcp | yes | 0 | 2979701 | 0 | 11 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 1372 |
| dos-udp | yes | 0 | 2973562 | 0 | 6 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 352 |
| mirai-greeth | yes | 0 | 2043383 | 0 | 4 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 4939 |
| mirai-greip | yes | 0 | 1066058 | 0 | 2 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 0 | 1427 |
| mirai-udpplain | yes | 0 | 1179939 | 0 | 10 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 0 | 556 |
| **all** | | 1230215 | 36323223 | | 156 | 66 | | 7193614 (19.80%) | 0 (0.000%) | | |

## Malicious frames per IoT-23 class (replayed)

- benign-1: none
- ddos-ackfrag: ddos-ackfrag 740764
- ddos-icmp: ddos-icmp 2993956
- ddos-icmpfrag: ddos-icmpfrag 1679882
- ddos-pshack: ddos-pshack 2989237
- ddos-rstfin: ddos-rstfin 2804535
- ddos-syn: ddos-syn 2097699
- ddos-synonymip: ddos-synonymip 2716557
- ddos-tcp: ddos-tcp 2984456
- ddos-udp: ddos-udp 2991571
- ddos-udpfrag: ddos-udpfrag 1103074
- dos-syn: dos-syn 2978849
- dos-tcp: dos-tcp 2979701
- dos-udp: dos-udp 2973562
- mirai-greeth: mirai-greeth 2043383
- mirai-greip: mirai-greip 1066058
- mirai-udpplain: mirai-udpplain 1179939

## Alerts per rule (benign / malicious / unmatched frames that fired them)

| rule | benign-1 | ddos-ackfrag | ddos-icmp | ddos-icmpfrag | ddos-pshack | ddos-rstfin | ddos-syn | ddos-synonymip | ddos-tcp | ddos-udp | ddos-udpfrag | dos-syn | dos-tcp | dos-udp | mirai-greeth | mirai-greip | mirai-udpplain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 Known C2 port 4444 | — | — | — | — | 0 / 1 / 0 | — | — | — | — | — | — | 0 / 2 / 0 | — | — | — | — | — |
| 2 Telnet (23) access | — | — | — | — | 0 / 1 / 0 | — | 0 / 0 / 0 | — | — | — | — | 0 / 1 / 0 | — | — | — | — | — |
| 3 Backdoor port 31337 | — | — | — | — | — | — | 0 / 0 / 0 | — | — | — | — | — | — | — | — | — | — |
| 111 MAC flood | — | — | — | 0 / 6 / 0 | — | — | — | — | — | — | — | — | — | — | — | — | — |
| 112 Broadcast storm | 1 / 0 / 0 | — | — | 0 / 3 / 0 | — | — | 0 / 0 / 0 | — | — | 0 / 0 / 0 | 0 / 0 / 0 | — | — | — | 0 / 0 / 0 | — | 0 / 0 / 0 |
| 115 Resource-exhaustion shed | — | — | — | — | — | — | 0 / 8 / 0 | — | — | — | — | — | — | — | — | — | — |
| 116 Beaconing | 20 / 0 / 0 | — | — | — | — | 0 / 0 / 0 | — | — | — | — | — | — | — | — | — | — | — |
| 119 DNS tunneling / DGA | 45 / 0 / 0 | 0 / 0 / 0 | — | 0 / 0 / 0 | 0 / 0 / 0 | — | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| 121 Rogue IPv6 router advertisement | — | 0 / 0 / 0 | — | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | — | — | — | — | 0 / 0 / 0 | — | — | — | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 |
| 127 ARP cache poisoning (IP claimed by a new MAC) | — | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 0 / 0 | — | — | — |
| 130 SYN flood on one service (many half-open connections) | — | — | — | — | — | — | 0 / 1 / 0 | 0 / 1 / 0 | — | — | — | 0 / 1 / 0 | — | — | — | — | — |
| 132 UDP flood from one LAN device | — | — | — | — | — | — | — | — | — | 0 / 16 / 0 | — | — | — | 0 / 3 / 0 | — | — | 0 / 8 / 0 |
| 134 TCP flood with no flags set (flood rate) | — | — | — | — | — | — | — | — | 0 / 21 / 0 | — | — | — | 0 / 5 / 0 | — | — | — | — |
| 135 Packet flood toward one LAN host (outside its conversations) | — | 0 / 2 / 0 | 0 / 1 / 0 | 0 / 9 / 0 | 0 / 2 / 0 | 0 / 1 / 0 | 0 / 1 / 0 | — | 0 / 1 / 0 | 0 / 1 / 0 | 0 / 7 / 0 | — | 0 / 1 / 0 | 0 / 3 / 0 | 0 / 4 / 0 | 0 / 2 / 0 | 0 / 2 / 0 |
| 201 TCP NULL scan | — | — | — | — | — | — | — | — | 0 / 21 / 0 | — | — | — | 0 / 5 / 0 | — | — | — | — |
| 301 SYN flood | — | — | — | — | — | — | 0 / 8 / 0 | 0 / 2 / 0 | — | — | — | 0 / 5 / 0 | — | — | — | — | — |

## Dropped frames per rule and verdict class (benign / malicious / unmatched), R-M2

| rule, class | benign-1 | ddos-ackfrag | ddos-icmp | ddos-icmpfrag | ddos-pshack | ddos-rstfin | ddos-syn | ddos-synonymip | ddos-tcp | ddos-udp | ddos-udpfrag | dos-syn | dos-tcp | dos-udp | mirai-greeth | mirai-greip | mirai-udpplain |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0, unattributed | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 0 / 0 | — |
| 115, rate-limit (over) | — | — | — | — | — | — | 0 / 23109 / 0 | — | — | — | — | — | — | — | — | — | — |
| 301, rate-limit (over) | — | — | — | — | — | — | 0 / 1890595 / 0 | 0 / 2665547 / 0 | — | — | — | 0 / 2614363 / 0 | — | — | — | — | — |

Alert counts are EVENTS after the kernel's deduplication (one per rule and source per 60 s), not frames.
