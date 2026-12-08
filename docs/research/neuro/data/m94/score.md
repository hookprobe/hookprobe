# Doc 94 score

Benign rule set B (any event on a benign corpus): 112, 116, 119

## Benign corpora

| corpus | replayed | frames | dropped | alert events | capture hours | events per hour |
|---|---|---|---|---|---|---|
| benign-1 | yes | 3000000 | 204 (0.0068%) | 158 | 8.04 | 19.7 |
| benign-2 | yes | 2765678 | 408 (0.0148%) | 143 | 7.25 | 19.7 |
| benign-3 | yes | 2935784 | 298 (0.0102%) | 157 | 8.03 | 19.5 |
| **all** | | 8701462 | 910 (0.0105%) | 458 | 23.32 | 19.6 |

Separation bar (benign frames dropped <= 0.01%): **FAIL**

## Attack classes

| class | corpus | replayed | attacker rule | attack frames | background frames | outcome | rules on attack frames (events) | attack frames dropped |
|---|---|---|---|---|---|---|---|---|
| DictionaryBruteForce | bf-dictionary | yes | pi>=10% | 29987 | 100234 | **HIT** | 124 (3) | 0 (0.00%) |
| DDoS-ACK_Fragmentation | ddos-ackfrag | yes | pi>=10% | 1901522 | 600181 | **HIT** | 1 (3), 2 (3), 3 (2), 112 (2) | 65 (0.00%) |
| DDoS-HTTP_Flood | ddos-http | yes | pi>=10% | 291363 | 2569565 | **MISS** | - | 0 (0.00%) |
| DDoS-ICMP_Flood | ddos-icmp | yes | pi>=10% | 2587057 | 412943 | **MISS** | - | 0 (0.00%) |
| DDoS-ICMP_Fragmentation | ddos-icmpfrag | yes | pi>=10% | 1801129 | 261921 | **MISS** | - | 0 (0.00%) |
| DDoS-PSHACK_Flood | ddos-pshack | yes | pi>=10% | 2551060 | 448940 | **HIT** | 1 (1), 3 (1) | 0 (0.00%) |
| DDoS-RSTFINFlood | ddos-rstfin | yes | pi>=10% | 2444447 | 555553 | **MISS** | - | 0 (0.00%) |
| DDoS-SlowLoris | ddos-slowloris | yes | none | 2304551 | 0 | **HIT** | 111 (9), 112 (1), 116 (10), 119 (41), 121 (4) | 147 (0.01%) |
| DDoS-SYN_Flood | ddos-syn | yes | pi>=10% | 2975481 | 24519 | **HIT** | 1 (1), 3 (1), 114 (3), 115 (19), 130 (1), 301 (28) | 2476791 (83.24%) |
| DDoS-SynonymousIP_Flood | ddos-synonymip | yes | pi>=10% | 2298663 | 701337 | **HIT** | 301 (1) | 2257464 (98.21%) |
| DDoS-TCP_Flood | ddos-tcp | yes | pi>=10% | 2507849 | 492151 | **HIT** | 201 (15) | 0 (0.00%) |
| DDoS-UDP_Flood | ddos-udp | yes | pi>=10% | 2986544 | 13456 | **HIT** | 3 (1), 132 (18) | 0 (0.00%) |
| DDoS-UDP_Fragmentation | ddos-udpfrag | yes | pi>=10% | 1818540 | 428581 | **NOISY** | 112 (1) | 19 (0.00%) |
| DoS-HTTP_Flood | dos-http | yes | pi>=10% | 2818696 | 181304 | **HIT** | 130 (5), 301 (12) | 519850 (18.44%) |
| DoS-SYN_Flood | dos-syn | yes | pi>=10% | 2971742 | 28258 | **HIT** | 1 (3), 2 (2), 3 (3), 130 (1), 301 (4) | 2046320 (68.86%) |
| DoS-TCP_Flood | dos-tcp | yes | pi>=10% | 2972373 | 27627 | **HIT** | 1 (3), 2 (3), 3 (4), 201 (5) | 0 (0.00%) |
| DoS-UDP_Flood | dos-udp | yes | pi>=10% | 2976014 | 23986 | **HIT** | 132 (4) | 0 (0.00%) |
| Mirai-greeth_flood | mirai-greeth | yes | pi>=10% | 2424356 | 575644 | **MISS** | - | 0 (0.00%) |
| Mirai-greip_flood | mirai-greip | yes | pi>=10% | 2175273 | 824727 | **NOISY** | 112 (2) | 22 (0.00%) |
| Mirai-udpplain | mirai-udpplain | yes | pi>=10% | 2719085 | 280915 | **HIT** | 132 (12) | 0 (0.00%) |
| Recon-HostDiscovery | rc-hostdisc | yes | pi>=10% | 662921 | 687856 | **HIT** | 1 (28), 2 (20), 3 (15), 111 (1775), 112 (5), 113 (62), 116 (6), 117 (7), 301 (25) | 281331 (42.44%) |
| Recon-OSScan | rc-osscan | yes | pi>=10% | 220027 | 746038 | **HIT** | 1 (23), 2 (60), 3 (21), 111 (2), 113 (85), 114 (1), 201 (31), 203 (34), 204 (31), 301 (46) | 82004 (37.27%) |
| Recon-PingSweep | rc-pingsweep | yes | none | 22369 | 0 | **NOISY** | 112 (2) | 1409 (6.30%) |
| Recon-PortScan | rc-portscan | yes | pi>=10% | 264854 | 549214 | **HIT** | 1 (26), 2 (62), 3 (19), 111 (2), 113 (69), 301 (49) | 104492 (39.45%) |
| VulnerabilityScan | rc-vulnscan | yes | none | 3000000 | 0 | **HIT** | 1 (5), 2 (10), 3 (7), 111 (148), 112 (3), 113 (21), 116 (71), 117 (1), 119 (167), 301 (9) | 66138 (2.20%) |
| MITM-ArpSpoofing | sp-arp | yes | none | 2133705 | 0 | **HIT** | 102 (1), 112 (8), 116 (5), 119 (85), 121 (1), 124 (1), 127 (182) | 5283 (0.25%) |
| DNS_Spoofing | sp-dns | yes | none | 1680799 | 0 | **HIT** | 3 (1), 102 (13), 112 (15), 116 (3), 119 (93), 121 (7), 127 (180), 130 (5) | 4402 (0.26%) |
| Backdoor_Malware | web-backdoor | yes | none | 33022 | 0 | **HIT** | 116 (1), 119 (2), 121 (2) | 0 (0.00%) |
| CommandInjection | web-cmdinj | yes | none | 55274 | 0 | **HIT** | 119 (3), 121 (2) | 0 (0.00%) |
| BrowserHijacking | web-hijack | yes | pi>=10% | 12438 | 43496 | **MISS** | - | 0 (0.00%) |
| SqlInjection | web-sqli | yes | none | 52846 | 0 | **NOISY** | 119 (3) | 0 (0.00%) |
| Uploading_Attack | web-upload | yes | none | 12839 | 0 | **NOISY** | 119 (1) | 0 (0.00%) |
| XSS | web-xss | yes | none | 39674 | 0 | **HIT** | 119 (5), 121 (2) | 0 (0.00%) |

## By category

| category | HIT | NOISY | MISS | not run |
|---|---|---|---|---|
| DDoS | 7 | 1 | 4 | 0 |
| DoS | 4 | 0 | 0 | 0 |
| Mirai | 1 | 1 | 1 | 0 |
| Recon | 4 | 1 | 0 | 0 |
| Spoofing | 2 | 0 | 0 | 0 |
| Web | 3 | 2 | 1 | 0 |
| BruteForce | 1 | 0 | 0 | 0 |
| **all** | 22 | 5 | 6 | 0 |
