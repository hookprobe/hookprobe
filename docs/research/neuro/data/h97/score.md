# Doc 97 score

```
{
 "stats": {
  "members": 447,
  "pcap_members": 447,
  "skipped_members": 0,
  "benign_frames": 109074825,
  "attack_frames": 30528,
  "compression": [
   8
  ],
  "uncompressed_bytes": 59922885603
 },
 "sessions": {
  "attacker_requests": 10788,
  "gap_minutes": [
   147.7,
   104.8
  ],
  "session_requests": {
   "bf": 6900,
   "xss": 3861,
   "sqli": 27
  }
 }
}
```

| slice | version | HTTP requests | request sources (private) | incidents (private src) | incidents per rule | signature hits |
|---|---|---|---|---|---|---|
| bf | v3 | 6900 | - (-) | 0 (-) | - | {} |
| bf | v4 | 6900 | - (-) | 8 (-) | {'H1': 0, 'H2': 0, 'H3': 0, 'H4': 0, 'H5': 0, 'H6': 8} | {} |
| bf | v5 | 6900 | 1 (0) | 8 (0) | {'H1': 0, 'H2': 0, 'H3': 0, 'H4': 0, 'H5': 0, 'H6': 8} | {} |
| xss | v3 | 3861 | - (-) | 4 (-) | - | {'xss': 1913} |
| xss | v4 | 3861 | - (-) | 4 (-) | {'H1': 4, 'H2': 0, 'H3': 0, 'H4': 0, 'H5': 0, 'H6': 0} | {'xss': 1912} |
| xss | v5 | 3861 | 1 (0) | 4 (0) | {'H1': 4, 'H2': 0, 'H3': 0, 'H4': 0, 'H5': 0, 'H6': 0} | {'xss': 1912} |
| sqli | v3 | 27 | - (-) | 2 (-) | - | {'xss': 2, 'sqli': 10} |
| sqli | v4 | 27 | - (-) | 2 (-) | {'H1': 2, 'H2': 0, 'H3': 0, 'H4': 0, 'H5': 0, 'H6': 0} | {'sqli': 10} |
| sqli | v5 | 27 | 1 (0) | 2 (0) | {'H1': 2, 'H2': 0, 'H3': 0, 'H4': 0, 'H5': 0, 'H6': 0} | {'sqli': 10} |
| benign | v3 | 620914 | - (-) | 485 (-) | - | {'cmdi': 2537, 'ssti': 7, 'rce_misc': 1} |
| benign | v4 | 620914 | - (-) | 154 (-) | {'H1': 0, 'H2': 0, 'H3': 153, 'H4': 1, 'H5': 0, 'H6': 0} | {} |
| benign | v5 | 620914 | 469 (443) | 154 (0) | {'H1': 0, 'H2': 0, 'H3': 153, 'H4': 1, 'H5': 0, 'H6': 0} | {} |

| gate | rule | result |
|---|---|---|
| R1 | bf session, v5 >= 1 incident | **PASS** (8) |
| R2 | xss session, v5 >= 1 incident | **PASS** (4) |
| R3 | sqli session, v5 >= 1 incident | **PASS** (2) |
| P1 | benign, v5 private-source incidents <= 63 (max(3, ceil(0.14 x 443))) | **PASS** (0) |

Overall: **PASS**
