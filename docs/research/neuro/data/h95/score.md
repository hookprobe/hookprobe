# Doc 95 score

| slice | HTTP requests | responses | 10-min pairs | alert windows (H1..H5) | incidents | signature hits |
|---|---|---|---|---|---|---|
| bf | 7311 | 7311 | 6 | {'H1': 0, 'H2': 0, 'H3': 0, 'H4': 0, 'H5': 0} | 0 | {} |
| xss | 1824 | 1824 | 3 | {'H1': 20, 'H2': 0, 'H3': 0, 'H4': 0, 'H5': 0} | 3 | {'xss': 888} |
| sqli | 77 | 77 | 12 | {'H1': 3, 'H2': 0, 'H3': 0, 'H4': 0, 'H5': 0} | 1 | {'sqli': 10} |
| other | 47116 | 46690 | 8509 | {'H1': 218, 'H3': 4, 'H2': 0, 'H4': 0, 'H5': 0} | 193 | {'cmdi': 512, 'rce_misc': 26, 'xss': 12} |
| monday | 54774 | 54629 | 10431 | {'H1': 269, 'H2': 2, 'H5': 4, 'H3': 0, 'H4': 0} | 228 | {'cmdi': 1072, 'rce_misc': 74, 'xss': 4} |

| gate | rule | result |
|---|---|---|
| W1 | sqli slice >= 1 incident | **PASS** |
| W2 | xss slice >= 1 incident | **PASS** |
| W3 | Monday benign <= 3 incidents | **FAIL** |

Overall: **FAIL**
Brute force (reported): 0 incident(s)
