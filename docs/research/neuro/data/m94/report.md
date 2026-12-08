# Doc 94: CICIoT2023 captures through heqk (detbench, QEMU)

| capture | replayed | benign frames | malicious frames | unmatched | alerts on malicious | alerts on benign | alerts on unmatched | malicious dropped | benign dropped | over cap | s |
|---|---|---|---|---|---|---|---|---|---|---|---|
| benign-1 | yes | 3000000 | 0 | 0 | 0 | 158 | 0 | 0 (0.00%) | 204 (0.007%) | 1 | 411 |
| benign-2 | yes | 2765678 | 0 | 0 | 0 | 143 | 0 | 0 (0.00%) | 408 (0.015%) | 0 | 434 |
| benign-3 | yes | 2935784 | 0 | 0 | 0 | 157 | 0 | 0 (0.00%) | 298 (0.010%) | 0 | 441 |
| bf-dictionary | yes | 0 | 29987 | 0 | 3 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 0 | 13 |
| ddos-ackfrag | yes | 0 | 1901522 | 0 | 10 | 0 | 0 | 65 (0.00%) | 0 (0.000%) | 0 | 636 |
| ddos-http | yes | 0 | 291363 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 0 | 245 |
| ddos-icmp | yes | 0 | 2587057 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 110 |
| ddos-icmpfrag | yes | 0 | 1801129 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 0 | 609 |
| ddos-pshack | yes | 0 | 2551060 | 0 | 2 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 134 |
| ddos-rstfin | yes | 0 | 2444447 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 136 |
| ddos-slowloris | yes | 0 | 2304551 | 0 | 65 | 0 | 0 | 147 (0.01%) | 0 (0.000%) | 0 | 214 |
| ddos-syn | yes | 0 | 2975481 | 0 | 53 | 0 | 0 | 2476791 (83.24%) | 0 (0.000%) | 1 | 115 |
| ddos-synonymip | yes | 0 | 2298663 | 0 | 1 | 0 | 0 | 2257464 (98.21%) | 0 (0.000%) | 1 | 114 |
| ddos-tcp | yes | 0 | 2507849 | 0 | 15 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 152 |
| ddos-udp | yes | 0 | 2986544 | 0 | 19 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 122 |
| ddos-udpfrag | yes | 0 | 1818540 | 0 | 1 | 0 | 0 | 19 (0.00%) | 0 (0.000%) | 0 | 620 |
| dos-http | yes | 0 | 2818696 | 0 | 17 | 0 | 0 | 519850 (18.44%) | 0 (0.000%) | 1 | 386 |
| dos-syn | yes | 0 | 2971742 | 0 | 13 | 0 | 0 | 2046320 (68.86%) | 0 (0.000%) | 1 | 127 |
| dos-tcp | yes | 0 | 2972373 | 0 | 15 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 153 |
| dos-udp | yes | 0 | 2976014 | 0 | 4 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 140 |
| mirai-greeth | yes | 0 | 2424356 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 579 |
| mirai-greip | yes | 0 | 2175273 | 0 | 2 | 0 | 0 | 22 (0.00%) | 0 (0.000%) | 1 | 565 |
| mirai-udpplain | yes | 0 | 2719085 | 0 | 12 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 1 | 551 |
| rc-hostdisc | yes | 0 | 662921 | 0 | 1943 | 0 | 0 | 281331 (42.44%) | 0 (0.000%) | 0 | 88 |
| rc-osscan | yes | 0 | 220027 | 0 | 334 | 0 | 0 | 82004 (37.27%) | 0 (0.000%) | 0 | 102 |
| rc-pingsweep | yes | 0 | 22369 | 0 | 2 | 0 | 0 | 1409 (6.30%) | 0 (0.000%) | 0 | 3 |
| rc-portscan | yes | 0 | 264854 | 0 | 227 | 0 | 0 | 104492 (39.45%) | 0 (0.000%) | 0 | 71 |
| rc-vulnscan | yes | 0 | 3000000 | 0 | 442 | 0 | 0 | 66138 (2.20%) | 0 (0.000%) | 1 | 302 |
| sp-arp | yes | 0 | 2133705 | 0 | 283 | 0 | 0 | 5283 (0.25%) | 0 (0.000%) | 0 | 308 |
| sp-dns | yes | 0 | 1680799 | 0 | 317 | 0 | 0 | 4402 (0.26%) | 0 (0.000%) | 0 | 198 |
| web-backdoor | yes | 0 | 33022 | 0 | 5 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 0 | 3 |
| web-cmdinj | yes | 0 | 55274 | 0 | 5 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 0 | 9 |
| web-hijack | yes | 0 | 12438 | 0 | 0 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 0 | 9 |
| web-sqli | yes | 0 | 52846 | 0 | 3 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 0 | 4 |
| web-upload | yes | 0 | 12839 | 0 | 1 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 0 | 1 |
| web-xss | yes | 0 | 39674 | 0 | 7 | 0 | 0 | 0 (0.00%) | 0 (0.000%) | 0 | 4 |
| **all** | | 8701462 | 53746500 | | 3801 | 458 | | 7845737 (14.60%) | 910 (0.010%) | | |

## Malicious frames per IoT-23 class (replayed)

- benign-1: none
- benign-2: none
- benign-3: none
- bf-dictionary: bf-dictionary 29987
- ddos-ackfrag: ddos-ackfrag 1901522
- ddos-http: ddos-http 291363
- ddos-icmp: ddos-icmp 2587057
- ddos-icmpfrag: ddos-icmpfrag 1801129
- ddos-pshack: ddos-pshack 2551060
- ddos-rstfin: ddos-rstfin 2444447
- ddos-slowloris: ddos-slowloris 2304551
- ddos-syn: ddos-syn 2975481
- ddos-synonymip: ddos-synonymip 2298663
- ddos-tcp: ddos-tcp 2507849
- ddos-udp: ddos-udp 2986544
- ddos-udpfrag: ddos-udpfrag 1818540
- dos-http: dos-http 2818696
- dos-syn: dos-syn 2971742
- dos-tcp: dos-tcp 2972373
- dos-udp: dos-udp 2976014
- mirai-greeth: mirai-greeth 2424356
- mirai-greip: mirai-greip 2175273
- mirai-udpplain: mirai-udpplain 2719085
- rc-hostdisc: rc-hostdisc 662921
- rc-osscan: rc-osscan 220027
- rc-pingsweep: rc-pingsweep 22369
- rc-portscan: rc-portscan 264854
- rc-vulnscan: rc-vulnscan 3000000
- sp-arp: sp-arp 2133705
- sp-dns: sp-dns 1680799
- web-backdoor: web-backdoor 33022
- web-cmdinj: web-cmdinj 55274
- web-hijack: web-hijack 12438
- web-sqli: web-sqli 52846
- web-upload: web-upload 12839
- web-xss: web-xss 39674

## Alerts per rule (benign / malicious / unmatched frames that fired them)

| rule | benign-1 | benign-2 | benign-3 | bf-dictionary | ddos-ackfrag | ddos-http | ddos-icmp | ddos-icmpfrag | ddos-pshack | ddos-rstfin | ddos-slowloris | ddos-syn | ddos-synonymip | ddos-tcp | ddos-udp | ddos-udpfrag | dos-http | dos-syn | dos-tcp | dos-udp | mirai-greeth | mirai-greip | mirai-udpplain | rc-hostdisc | rc-osscan | rc-pingsweep | rc-portscan | rc-vulnscan | sp-arp | sp-dns | web-backdoor | web-cmdinj | web-hijack | web-sqli | web-upload | web-xss |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 Known C2 port 4444 | — | — | — | — | 0 / 3 / 0 | — | — | — | 0 / 1 / 0 | — | — | 0 / 1 / 0 | — | — | — | — | — | 0 / 3 / 0 | 0 / 3 / 0 | — | — | — | — | 0 / 28 / 0 | 0 / 23 / 0 | — | 0 / 26 / 0 | 0 / 5 / 0 | — | — | — | — | — | — | — | — |
| 2 Telnet (23) access | — | — | — | — | 0 / 3 / 0 | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 2 / 0 | 0 / 3 / 0 | — | — | — | — | 0 / 20 / 0 | 0 / 60 / 0 | — | 0 / 62 / 0 | 0 / 10 / 0 | — | — | — | — | — | — | — | — |
| 3 Backdoor port 31337 | — | — | — | — | 0 / 2 / 0 | — | — | — | 0 / 1 / 0 | — | — | 0 / 1 / 0 | — | — | 0 / 1 / 0 | — | — | 0 / 3 / 0 | 0 / 4 / 0 | — | — | — | — | 0 / 15 / 0 | 0 / 21 / 0 | — | 0 / 19 / 0 | 0 / 7 / 0 | — | 0 / 1 / 0 | — | — | — | — | — | — |
| 102 ARP spoofing | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 1 / 0 | 0 / 13 / 0 | — | — | — | — | — | — |
| 111 MAC flood | — | — | — | — | — | — | — | — | — | — | 0 / 9 / 0 | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 1775 / 0 | 0 / 2 / 0 | — | 0 / 2 / 0 | 0 / 148 / 0 | — | — | — | — | — | — | — | — |
| 112 Broadcast storm | 1 / 0 / 0 | 2 / 0 / 0 | 2 / 0 / 0 | — | 0 / 2 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | — | 0 / 1 / 0 | — | 0 / 0 / 0 | 0 / 0 / 0 | — | 0 / 1 / 0 | — | — | — | — | 0 / 0 / 0 | 0 / 2 / 0 | — | 0 / 5 / 0 | 0 / 0 / 0 | 0 / 2 / 0 | 0 / 0 / 0 | 0 / 3 / 0 | 0 / 8 / 0 | 0 / 15 / 0 | — | — | — | — | — | — |
| 113 Port scan | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 62 / 0 | 0 / 85 / 0 | — | 0 / 69 / 0 | 0 / 21 / 0 | — | — | — | — | — | — | — | — |
| 114 New-connection rate shed | — | — | — | — | — | — | — | — | — | — | — | 0 / 3 / 0 | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 1 / 0 | — | — | — | — | — | — | — | — | — | — | — |
| 115 Resource-exhaustion shed | — | — | — | — | — | 0 / 0 / 0 | — | — | — | — | — | 0 / 19 / 0 | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| 116 Beaconing | 45 / 0 / 0 | 49 / 0 / 0 | 52 / 0 / 0 | 0 / 0 / 0 | — | — | — | — | — | — | 0 / 10 / 0 | — | — | — | 0 / 0 / 0 | — | 0 / 0 / 0 | — | — | — | — | — | 0 / 0 / 0 | 0 / 6 / 0 | — | — | — | 0 / 71 / 0 | 0 / 5 / 0 | 0 / 3 / 0 | 0 / 1 / 0 | — | 0 / 0 / 0 | — | — | — |
| 117 Lateral movement | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 7 / 0 | — | — | — | 0 / 1 / 0 | — | — | — | — | — | — | — | — |
| 119 DNS tunneling / DGA | 112 / 0 / 0 | 92 / 0 / 0 | 103 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 41 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | — | 0 / 0 / 0 | 0 / 167 / 0 | 0 / 85 / 0 | 0 / 93 / 0 | 0 / 2 / 0 | 0 / 3 / 0 | 0 / 0 / 0 | 0 / 3 / 0 | 0 / 1 / 0 | 0 / 5 / 0 |
| 121 Rogue IPv6 router advertisement | — | — | — | — | 0 / 0 / 0 | 0 / 0 / 0 | — | — | — | 0 / 0 / 0 | 0 / 4 / 0 | — | 0 / 0 / 0 | — | — | 0 / 0 / 0 | — | — | — | — | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | — | — | — | — | 0 / 1 / 0 | 0 / 7 / 0 | 0 / 2 / 0 | 0 / 2 / 0 | 0 / 0 / 0 | — | — | 0 / 2 / 0 |
| 124 Brute force on a login service | — | — | — | 0 / 3 / 0 | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 1 / 0 | — | — | — | — | — | — | — |
| 127 ARP cache poisoning (IP claimed by a new MAC) | — | — | — | — | — | — | — | 0 / 0 / 0 | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 0 / 0 | — | — | — | 0 / 182 / 0 | 0 / 180 / 0 | — | — | — | — | — | — |
| 130 SYN flood on one service (many half-open connections) | — | — | — | — | — | 0 / 0 / 0 | — | — | — | — | — | 0 / 1 / 0 | 0 / 0 / 0 | — | — | — | 0 / 5 / 0 | 0 / 1 / 0 | — | — | — | — | — | — | — | — | — | — | — | 0 / 5 / 0 | — | — | — | — | — | — |
| 132 UDP flood from one LAN device | — | — | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 18 / 0 | — | — | — | — | 0 / 4 / 0 | — | — | 0 / 12 / 0 | — | — | — | — | — | — | — | — | — | — | — | — | — |
| 201 TCP NULL scan | — | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 15 / 0 | — | — | — | — | 0 / 5 / 0 | — | — | — | — | — | 0 / 31 / 0 | — | — | — | — | — | — | — | — | — | — | — |
| 203 TCP Xmas scan | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 34 / 0 | — | — | — | — | — | — | — | — | — | — | — |
| 204 TCP SYN-FIN scan | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 31 / 0 | — | — | — | — | — | — | — | — | — | — | — |
| 301 SYN flood | — | — | — | — | — | 0 / 0 / 0 | — | — | — | — | — | 0 / 28 / 0 | 0 / 1 / 0 | — | — | — | 0 / 12 / 0 | 0 / 4 / 0 | — | — | — | — | — | 0 / 25 / 0 | 0 / 46 / 0 | — | 0 / 49 / 0 | 0 / 9 / 0 | — | — | — | — | — | — | — | — |

## Dropped frames per rule and verdict class (benign / malicious / unmatched), R-M2

| rule, class | benign-1 | benign-2 | benign-3 | bf-dictionary | ddos-ackfrag | ddos-http | ddos-icmp | ddos-icmpfrag | ddos-pshack | ddos-rstfin | ddos-slowloris | ddos-syn | ddos-synonymip | ddos-tcp | ddos-udp | ddos-udpfrag | dos-http | dos-syn | dos-tcp | dos-udp | mirai-greeth | mirai-greip | mirai-udpplain | rc-hostdisc | rc-osscan | rc-pingsweep | rc-portscan | rc-vulnscan | sp-arp | sp-dns | web-backdoor | web-cmdinj | web-hijack | web-sqli | web-upload | web-xss |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0, unattributed | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 0 / 0 | — | — | — | — | — | — | 0 / 842 / 0 | 0 / 1068 / 0 | — | — | — | — | — | — |
| 112, rate-limit (over) | 204 / 0 / 0 | 408 / 0 / 0 | 298 / 0 / 0 | — | 0 / 65 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | 0 / 0 / 0 | — | 0 / 147 / 0 | — | 0 / 0 / 0 | 0 / 0 / 0 | — | 0 / 19 / 0 | — | — | — | — | 0 / 0 / 0 | 0 / 22 / 0 | — | 0 / 1743 / 0 | 0 / 0 / 0 | 0 / 1409 / 0 | 0 / 0 / 0 | 0 / 776 / 0 | 0 / 4441 / 0 | 0 / 3334 / 0 | — | — | — | — | — | — |
| 113, rate-limit (over) | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 66497 / 0 | 0 / 8030 / 0 | — | 0 / 10318 / 0 | 0 / 11192 / 0 | — | — | — | — | — | — | — | — |
| 113, confirmed | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 200843 / 0 | 0 / 40048 / 0 | — | 0 / 51800 / 0 | 0 / 50785 / 0 | — | — | — | — | — | — | — | — |
| 114, rate-limit (over) | — | — | — | — | — | — | — | — | — | — | — | 0 / 11903 / 0 | — | — | — | — | — | — | — | — | — | — | — | — | 0 / 4 / 0 | — | — | — | — | — | — | — | — | — | — | — |
| 115, rate-limit (over) | — | — | — | — | — | 0 / 0 / 0 | — | — | — | — | — | 0 / 79695 / 0 | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — | — |
| 301, rate-limit (over) | — | — | — | — | — | 0 / 0 / 0 | — | — | — | — | — | 0 / 2385193 / 0 | 0 / 2257464 / 0 | — | — | — | 0 / 519850 / 0 | 0 / 2046320 / 0 | — | — | — | — | — | 0 / 12248 / 0 | 0 / 33922 / 0 | — | 0 / 42374 / 0 | 0 / 3385 / 0 | — | — | — | — | — | — | — | — |

Alert counts are EVENTS after the kernel's deduplication (one per rule and source per 60 s), not frames.
