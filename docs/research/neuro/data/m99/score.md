# Doc 99 score

Noise rules N (doc 94 section 10.3): 1, 2, 3, 111, 121
Benign rule set B (any event on the benign corpus): 112, 116, 119

## Benign corpus

| corpus | replayed | frames | dropped | alert events | events per rule | capture hours | events per hour |
|---|---|---|---|---|---|---|---|
| benign-1 | yes | 1230215 | 0 (0.0000%) | 66 | 112 (1), 116 (20), 119 (45) | 3.46 | 19.1 |

## Attack corpora

| role | class | corpus | replayed | attacker rule | attack frames | background frames | outcome | rules on attack frames (events) | attack frames dropped |
|---|---|---|---|---|---|---|---|---|---|
| R-M8 | DDoS-ACK_Fragmentation | ddos-ackfrag | yes | pi>=10% | 740764 | 202052 | **HIT** | 135 (2) | 0 (0.00%) |
| R-M8 | DDoS-ICMP_Flood | ddos-icmp | yes | pi>=10% | 2993956 | 6044 | **HIT** | 135 (1) | 0 (0.00%) |
| R-M8 | DDoS-ICMP_Fragmentation | ddos-icmpfrag | yes | pi>=10% | 1679882 | 302517 | **HIT** | 111 (6), 112 (3), 135 (9) | 0 (0.00%) |
| R-M8 | DDoS-PSHACK_Flood | ddos-pshack | yes | pi>=10% | 2989237 | 10763 | **HIT** | 1 (1), 2 (1), 135 (2) | 0 (0.00%) |
| R-M8 | DDoS-RSTFINFlood | ddos-rstfin | yes | pi>=10% | 2804535 | 195465 | **HIT** | 135 (1) | 0 (0.00%) |
| R-M8 | DDoS-UDP_Fragmentation | ddos-udpfrag | yes | pi>=10% | 1103074 | 436664 | **HIT** | 135 (7) | 0 (0.00%) |
| R-M8 | Mirai-greeth_flood | mirai-greeth | yes | pi>=10% | 2043383 | 956617 | **HIT** | 135 (4) | 0 (0.00%) |
| R-M8 | Mirai-greip_flood | mirai-greip | yes | pi>=10% | 1066058 | 130173 | **HIT** | 135 (2) | 0 (0.00%) |
| R-M9 | DDoS-TCP_Flood | ddos-tcp | yes | pi>=10% | 2984456 | 15544 | **HIT** | 134 (21), 135 (1), 201 (21) | 0 (0.00%) |
| R-M9 | DoS-TCP_Flood | dos-tcp | yes | pi>=10% | 2979701 | 20299 | **HIT** | 134 (5), 135 (1), 201 (5) | 0 (0.00%) |
| REG | DDoS-SYN_Flood | ddos-syn | yes | pi>=10% | 2097699 | 902301 | **HIT** | 115 (8), 130 (1), 135 (1), 301 (8) | 1913704 (91.23%) |
| REG | DDoS-SynonymousIP_Flood | ddos-synonymip | yes | pi>=10% | 2716557 | 283443 | **HIT** | 130 (1), 301 (2) | 2665547 (98.12%) |
| REG | DDoS-UDP_Flood | ddos-udp | yes | pi>=10% | 2991571 | 8429 | **HIT** | 132 (16), 135 (1) | 0 (0.00%) |
| REG | DoS-SYN_Flood | dos-syn | yes | pi>=10% | 2978849 | 21151 | **HIT** | 1 (2), 2 (1), 130 (1), 301 (5) | 2614363 (87.76%) |
| REG | DoS-UDP_Flood | dos-udp | yes | pi>=10% | 2973562 | 26438 | **HIT** | 132 (3), 135 (3) | 0 (0.00%) |
| REG | Mirai-udpplain | mirai-udpplain | yes | pi>=10% | 1179939 | 326048 | **HIT** | 132 (8), 135 (2) | 0 (0.00%) |

## Gates

| gate | rule | result |
|---|---|---|
| G1 | R-M8: 135 not in B, and 135 on attack frames in >= 6 of 8 R-M8 corpora | **PASS** (8 of 8; 135 not in B) |
| G2 | R-M9: 134 on attack frames in both TCP floods | **PASS** (ddos-tcp yes, dos-tcp yes) |
| G3 | REG: every regression flood a HIT with its doc 94 rule family | **PASS** (6 of 6) |
| G4 | R-M7: benign frames dropped <= 0.01% | **PASS** (0.0000%) |

Overall: **PASS**
